import fs from 'node:fs';
import path from 'node:path';
import dns from 'node:dns';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { PROFILE_DIR, appendEvent, readBackup, saveState, writeBackup } from './state.mjs';
import { getPhysicalIpv4Interfaces } from './probes.mjs';

const execFileAsync = promisify(execFile);

export const HOSTS_PATH =
  process.platform === 'win32'
    ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts')
    : '/etc/hosts';

const LOCK_START = '# >>> ExitGuard LOCK START (DO NOT EDIT MANUALLY)';
const LOCK_END = '# <<< ExitGuard LOCK END';
const LEGACY_LOCK_START = '# >>> EnvGuardWB LOCK START (DO NOT EDIT MANUALLY)';
const LEGACY_LOCK_END = '# <<< EnvGuardWB LOCK END';

export const LOCK_DOMAINS_BY_PLATFORM = {
  claude: ['claude.ai', 'api.anthropic.com', 'console.anthropic.com'],
  openai: ['chatgpt.com', 'api.openai.com', 'auth.openai.com', 'platform.openai.com'],
  gemini: ['gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com']
};

export const PLATFORM_LAUNCH_URLS = {
  claude: 'https://claude.ai',
  openai: 'https://chatgpt.com',
  gemini: 'https://gemini.google.com'
};

const FIREWALL_RULE_SPECS = {
  quic: {
    name: 'ExitGuard_Block_QUIC_UDP443',
    label: '阻断 QUIC (UDP 443 出站)',
    args: ['advfirewall', 'firewall', 'add', 'rule', 'name=ExitGuard_Block_QUIC_UDP443', 'dir=out', 'action=block', 'protocol=UDP', 'remoteport=443']
  },
  ipv6: {
    name: 'ExitGuard_Block_Public_IPv6',
    label: '阻断公网 IPv6 (2000::/3 出站)',
    args: ['advfirewall', 'firewall', 'add', 'rule', 'name=ExitGuard_Block_Public_IPv6', 'dir=out', 'action=block', 'remoteip=2000::/3']
  },
  udpLeak: {
    name: 'ExitGuard_Block_STUN_UDP',
    label: '阻断 STUN / WebRTC UDP 出站 (3478, 3479, 5349, 19302-19309，不影响 DNS)',
    args: ['advfirewall', 'firewall', 'add', 'rule', 'name=ExitGuard_Block_STUN_UDP', 'dir=out', 'action=block', 'protocol=UDP', 'remoteport=3478,3479,5349,19302-19309']
  }
};

const LEGACY_FIREWALL_RULE_NAMES = [
  'EnvGuardWB_Block_QUIC_UDP443',
  'EnvGuardWB_Block_Public_IPv6',
  'EnvGuardWB_Block_STUN_UDP',
  'EnvGuardWB_Block_UDP_Leak_DNS_STUN'
];

const KILLSWITCH_V4_RULE = 'ExitGuard_Drift_KillSwitch_V4';
const KILLSWITCH_V6_RULE = 'ExitGuard_Drift_KillSwitch_V6';
const LEGACY_KILLSWITCH_RULES = ['EnvGuardWB_Drift_KillSwitch_V4', 'EnvGuardWB_Drift_KillSwitch_V6'];
const PHYSICAL_ANTI_DIRECT_V4_RULE = 'ExitGuard_Block_Physical_Direct_AI_V4';
const cachedResolvedDomainIps = new Map();

function isPublicRoutableIp(ip = '') {
  if (!ip) return false;
  if (/^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return false;
  if (/^(::|::1|fe80:|fc|fd)/i.test(ip)) return false;
  return true;
}

async function resolveWithTimeout(fn, timeoutMs = 1800) {
  try {
    return await Promise.race([
      fn(),
      new Promise((_, reject) => setTimeout(() => reject(new Error('DNS_TIMEOUT')), timeoutMs))
    ]);
  } catch {
    return [];
  }
}

export async function resolveDomainsToPublicIps(domains = []) {
  const v4Set = new Set();
  const v6Set = new Set();

  await Promise.all(
    domains.map(async (domain) => {
      const [r4, r6] = await Promise.all([
        resolveWithTimeout(() => dns.promises.resolve4(domain)),
        resolveWithTimeout(() => dns.promises.resolve6(domain))
      ]);
      const clean4 = (Array.isArray(r4) ? r4 : []).filter(isPublicRoutableIp);
      const clean6 = (Array.isArray(r6) ? r6 : []).filter(isPublicRoutableIp);
      if (clean4.length > 0 || clean6.length > 0) {
        cachedResolvedDomainIps.set(domain, { v4: clean4, v6: clean6 });
      }
      const effective = clean4.length > 0 || clean6.length > 0 ? { v4: clean4, v6: clean6 } : cachedResolvedDomainIps.get(domain);
      if (effective) {
        for (const ip of effective.v4) v4Set.add(ip);
        for (const ip of effective.v6) v6Set.add(ip);
      }
    })
  );

  return { v4: [...v4Set], v6: [...v6Set] };
}

export async function flushWindowsDnsCache() {
  if (process.platform !== 'win32') return false;
  const res = await safeExec('ipconfig.exe', ['/flushdns'], 3500);
  return res.ok;
}

export async function applyKillSwitchFirewall(ips = { v4: [], v6: [] }) {
  if (process.platform !== 'win32') return { ok: false, rulesApplied: 0 };
  await removeKillSwitchFirewall();

  let rulesApplied = 0;
  let hadError = false;
  if (ips.v4 && ips.v4.length > 0) {
    const res = await safeExec(
      'netsh.exe',
      ['advfirewall', 'firewall', 'add', 'rule', `name=${KILLSWITCH_V4_RULE}`, 'dir=out', 'action=block', `remoteip=${ips.v4.join(',')}`],
      4000
    );
    if (res.ok) rulesApplied++;
    else hadError = true;
  }
  if (ips.v6 && ips.v6.length > 0) {
    const res = await safeExec(
      'netsh.exe',
      ['advfirewall', 'firewall', 'add', 'rule', `name=${KILLSWITCH_V6_RULE}`, 'dir=out', 'action=block', `remoteip=${ips.v6.join(',')}`],
      4000
    );
    if (res.ok) rulesApplied++;
    else hadError = true;
  }
  return { ok: !hadError && rulesApplied > 0, rulesApplied };
}

export async function removeKillSwitchFirewall() {
  if (process.platform !== 'win32') return { ok: true, removed: 0 };
  let removed = 0;
  for (const name of [KILLSWITCH_V4_RULE, KILLSWITCH_V6_RULE, ...LEGACY_KILLSWITCH_RULES]) {
    const res = await safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`], 3500);
    if (res.ok) removed++;
  }
  return { ok: true, removed };
}

async function safeExec(cmd, args, timeout = 5000) {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      timeout,
      windowsHide: true,
      maxBuffer: 2 * 1024 * 1024
    });
    return { ok: true, stdout: stdout.trim(), stderr: stderr.trim() };
  } catch (err) {
    return {
      ok: false,
      stdout: (err.stdout || '').toString().trim(),
      stderr: (err.stderr || err.message || '').toString().trim(),
      code: err.code
    };
  }
}

export function getHostsLockStatus() {
  try {
    const content = fs.readFileSync(HOSTS_PATH, 'utf8');
    const blocks = [
      [LOCK_START, LOCK_END],
      [LEGACY_LOCK_START, LEGACY_LOCK_END]
    ];
    let locked = false;
    const lockedDomains = new Set();
    for (const [startMarker, endMarker] of blocks) {
      const startIdx = content.indexOf(startMarker);
      const endIdx = content.indexOf(endMarker);
      if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
        locked = true;
        const block = content.slice(startIdx, endIdx);
        for (const line of block.split(/\r?\n/)) {
          const m = line.match(/^0\.0\.0\.0\s+(\S+)/);
          if (m) lockedDomains.add(m[1]);
        }
      }
    }
    return { readable: true, locked, lockedDomains: [...lockedDomains], path: HOSTS_PATH };
  } catch (err) {
    return { readable: false, locked: false, lockedDomains: [], path: HOSTS_PATH, error: err.message };
  }
}

function stripLockBlock(content) {
  let out = content;
  for (const [startMarker, endMarker] of [
    [LOCK_START, LOCK_END],
    [LEGACY_LOCK_START, LEGACY_LOCK_END]
  ]) {
    const re = new RegExp(
      `\\r?\\n?${startMarker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[\\s\\S]*?${endMarker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\r?\\n?`,
      'g'
    );
    out = out.replace(re, '\n');
  }
  return out.trimEnd() + '\n';
}

export async function applyHostsLock(platforms, state, { skipIfAlreadyLocked = false } = {}) {
  const domains = [...new Set((platforms || ['claude', 'openai', 'gemini']).flatMap((p) => LOCK_DOMAINS_BY_PLATFORM[p] || []))];
  const currentStatus = getHostsLockStatus();
  if (skipIfAlreadyLocked && currentStatus.locked) {
    return { ok: true, locked: true, alreadyLocked: true, domains: currentStatus.lockedDomains };
  }

  // Resolve real destination IPs BEFORE locking hosts so firewall can instantly drop already-open Chrome TCP/QUIC sockets
  const resolvedIps = await resolveDomainsToPublicIps(domains);

  const blockLines = [
    LOCK_START,
    `# Updated: ${new Date().toISOString()}`,
    ...domains.flatMap((d) => [`0.0.0.0 ${d}`, `:: ${d}`]),
    LOCK_END
  ];

  let originalContent = '';
  try {
    originalContent = fs.readFileSync(HOSTS_PATH, 'utf8');
  } catch (err) {
    return { ok: false, requiresAdmin: true, error: `无法读取 hosts 文件: ${err.message}` };
  }

  const backup = writeBackup('hosts-lock', { hostsContent: originalContent, domains });
  const nextContent = stripLockBlock(originalContent) + '\n' + blockLines.join('\r\n') + '\r\n';

  try {
    fs.writeFileSync(HOSTS_PATH, nextContent, 'utf8');
    const [fwRes, dnsFlushed] = await Promise.all([
      applyKillSwitchFirewall(resolvedIps),
      flushWindowsDnsCache()
    ]);
    state.protection.hostsLocked = true;
    state.protection.lastBackupId = backup.id;
    const totalBlockedIps = resolvedIps.v4.length + resolvedIps.v6.length;
    appendEvent(
      state,
      'warn',
      'protection',
      '已启用防误连硬熔断（防火墙秒断旧连接 + hosts）',
      `已阻断 ${domains.length} 个域名${fwRes.ok ? `，防火墙同步封锁 ${totalBlockedIps} 个活动目标 IP 以瞬间掐断已有长连接` : ''}${dnsFlushed ? '，已刷新系统 DNS 缓存' : ''}，备份 ID: ${backup.id}`
    );
    return {
      ok: true,
      locked: true,
      domains,
      blockedIps: resolvedIps,
      killSwitchApplied: fwRes.ok,
      dnsFlushed,
      backupId: backup.id
    };
  } catch (err) {
    return {
      ok: false,
      requiresAdmin: true,
      backupId: backup.id,
      error: `写入 hosts 需要管理员权限 (${err.code || err.message})`,
      previewBlock: blockLines.join('\n')
    };
  }
}

export async function removeHostsLock(state) {
  let originalContent = '';
  try {
    originalContent = fs.readFileSync(HOSTS_PATH, 'utf8');
  } catch (err) {
    return { ok: false, requiresAdmin: true, error: `无法读取 hosts 文件: ${err.message}` };
  }
  const nextContent = stripLockBlock(originalContent);
  try {
    fs.writeFileSync(HOSTS_PATH, nextContent, 'utf8');
    const [fwRes, dnsFlushed] = await Promise.all([
      removeKillSwitchFirewall(),
      flushWindowsDnsCache()
    ]);
    state.protection.hostsLocked = false;
    appendEvent(
      state,
      'ok',
      'protection',
      '已解除防误连硬熔断锁定',
      `已恢复 hosts${fwRes.removed > 0 ? `并移除 ${fwRes.removed} 条熔断防火墙规则` : ''}${dnsFlushed ? '，已刷新系统 DNS 缓存' : ''}`
    );
    return { ok: true, locked: false, killSwitchRemoved: fwRes.removed, dnsFlushed };
  } catch (err) {
    return {
      ok: false,
      requiresAdmin: true,
      error: `解除 hosts 锁定需要管理员权限 (${err.code || err.message})`
    };
  }
}

export async function removePhysicalAntiDirectGuard() {
  if (process.platform !== 'win32') return { ok: true, removed: 0 };
  const res = await safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${PHYSICAL_ANTI_DIRECT_V4_RULE}`], 3500);
  return { ok: true, removed: res.ok ? 1 : 0 };
}

export async function applyPhysicalAntiDirectGuard(platforms = ['claude', 'openai', 'gemini']) {
  if (process.platform !== 'win32') return { ok: false, blockedIpCount: 0, physicalIps: [] };
  await removePhysicalAntiDirectGuard();

  const physicalIfaces = getPhysicalIpv4Interfaces();
  const physicalIps = [...new Set(physicalIfaces.map((i) => i.ip).filter(Boolean))];
  if (physicalIps.length === 0) return { ok: false, blockedIpCount: 0, physicalIps: [] };

  const domains = [...new Set((platforms || ['claude', 'openai', 'gemini']).flatMap((p) => LOCK_DOMAINS_BY_PLATFORM[p] || []))];
  const resolved = await resolveDomainsToPublicIps(domains);
  if (resolved.v4.length === 0) return { ok: false, blockedIpCount: 0, physicalIps };

  const res = await safeExec(
    'netsh.exe',
    [
      'advfirewall',
      'firewall',
      'add',
      'rule',
      `name=${PHYSICAL_ANTI_DIRECT_V4_RULE}`,
      'dir=out',
      'action=block',
      `localip=${physicalIps.join(',')}`,
      `remoteip=${resolved.v4.join(',')}`
    ],
    4000
  );
  return {
    ok: res.ok,
    blockedIpCount: resolved.v4.length,
    physicalIps,
    error: res.ok ? '' : res.stderr || res.stdout || '执行失败'
  };
}

export async function listActiveFirewallRules() {
  if (process.platform !== 'win32') return [];
  const active = [];
  const allSpecs = [
    ...Object.entries(FIREWALL_RULE_SPECS).map(([key, spec]) => ({ key, name: spec.name, label: spec.label })),
    { key: 'physicalAntiDirect', name: PHYSICAL_ANTI_DIRECT_V4_RULE, label: '0ms 物理网卡防直连 AI（禁止绕过 TUN 直出）' },
    { key: 'killswitchV4', name: KILLSWITCH_V4_RULE, label: '硬熔断目标 IPv4 出站阻断（掐断旧连接）' },
    { key: 'killswitchV6', name: KILLSWITCH_V6_RULE, label: '硬熔断目标 IPv6 出站阻断（掐断旧连接）' }
  ];
  for (const spec of allSpecs) {
    const res = await safeExec('netsh.exe', ['advfirewall', 'firewall', 'show', 'rule', `name=${spec.name}`], 3000);
    if (res.ok && res.stdout && !/No rules match|没有与指定标准相匹配的规则/i.test(res.stdout)) {
      active.push({ key: spec.key, name: spec.name, label: spec.label });
    }
  }
  return active;
}

export async function applyFirewallGuard({ quic = true, ipv6 = false, udpLeak = true, physicalAntiDirect = true, platforms = ['claude', 'openai', 'gemini'] }, state) {
  const selected = [];
  if (quic) selected.push(FIREWALL_RULE_SPECS.quic);
  if (ipv6) selected.push(FIREWALL_RULE_SPECS.ipv6);
  if (udpLeak) selected.push(FIREWALL_RULE_SPECS.udpLeak);

  const previewCommands = selected.map((s) => `netsh ${s.args.join(' ')}`);
  if (process.platform !== 'win32') {
    return { ok: false, error: '当前非 Windows 平台，仅提供命令预览', previewCommands };
  }

  // First clean previous managed rules to avoid duplicates
  await removeFirewallGuard(state, true);

  const applied = [];
  const failed = [];
  for (const spec of selected) {
    const res = await safeExec('netsh.exe', spec.args, 4000);
    if (res.ok) {
      applied.push({ name: spec.name, label: spec.label });
    } else {
      failed.push({ name: spec.name, error: res.stderr || res.stdout || '执行失败' });
    }
  }

  if (physicalAntiDirect && failed.length === 0) {
    const antiDirect = await applyPhysicalAntiDirectGuard(platforms);
    if (antiDirect.ok) {
      applied.push({
        name: PHYSICAL_ANTI_DIRECT_V4_RULE,
        label: `0ms 物理网卡防直连 AI (${antiDirect.physicalIps.join(',')} → 阻断 ${antiDirect.blockedIpCount} 个目标 IP)`
      });
    }
  }

  state.protection.firewallRules = applied.map((a) => a.name);
  saveState(state);

  if (failed.length > 0) {
    return {
      ok: false,
      requiresAdmin: true,
      applied,
      failed,
      previewCommands,
      error: '应用 Windows 防火墙规则需要以管理员身份运行本助手（或复制下方命令在管理员终端执行）'
    };
  }

  appendEvent(state, 'ok', 'protection', '已应用 Windows 防火墙网络加固', applied.map((a) => a.label).join('；') || '无规则启用');
  return { ok: true, applied, previewCommands };
}

export async function removeFirewallGuard(state, silent = false) {
  if (process.platform !== 'win32') return { ok: true, removed: [] };
  const removed = [];
  const errors = [];
  const namesToDelete = [
    ...Object.values(FIREWALL_RULE_SPECS).map((s) => s.name),
    PHYSICAL_ANTI_DIRECT_V4_RULE,
    ...LEGACY_FIREWALL_RULE_NAMES
  ];
  for (const ruleName of namesToDelete) {
    const res = await safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}`], 3500);
    if (res.ok) {
      removed.push(ruleName);
    } else if (!/No rules match|没有与指定标准相匹配的规则/i.test(`${res.stdout} ${res.stderr}`)) {
      errors.push({ name: ruleName, error: res.stderr || res.stdout });
    }
  }
  state.protection.firewallRules = [];
  saveState(state);
  if (!silent) {
    appendEvent(state, 'info', 'protection', '已清理 ExitGuard 防火墙规则', `移除 ${removed.length} 条托管规则`);
  }
  return { ok: errors.length === 0, removed, errors };
}

export async function getCommonWindowsTimezones() {
  return [
    { id: 'Pacific Standard Time', label: '美国西部 (UTC-8 · Los Angeles)' },
    { id: 'Eastern Standard Time', label: '美国东部 (UTC-5 · New York)' },
    { id: 'GMT Standard Time', label: '英国伦敦 (UTC+0 · London)' },
    { id: 'W. Europe Standard Time', label: '欧洲中部 (UTC+1 · Frankfurt/Amsterdam)' },
    { id: 'Singapore Standard Time', label: '新加坡 (UTC+8 · Singapore)' },
    { id: 'Tokyo Standard Time', label: '日本东京 (UTC+9 · Tokyo)' },
    { id: 'Korea Standard Time', label: '韩国首尔 (UTC+9 · Seoul)' },
    { id: 'AUS Eastern Standard Time', label: '澳大利亚悉尼 (UTC+10 · Sydney)' },
    { id: 'China Standard Time', label: '中国标准时间 (UTC+8 · Beijing/Shanghai)' }
  ];
}

export async function applyWindowsTimezone(targetTzId, state) {
  if (process.platform !== 'win32') {
    return { ok: false, error: '当前仅支持 Windows tzutil 时区对齐' };
  }
  const listRes = await safeExec('tzutil.exe', ['/l'], 4000);
  if (!listRes.ok) {
    return { ok: false, error: '无法读取系统有效时区列表' };
  }
  const validLines = listRes.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!validLines.includes(targetTzId)) {
    return { ok: false, error: `非法或系统不支持的时区 ID: ${targetTzId}` };
  }

  const currentRes = await safeExec('tzutil.exe', ['/g'], 3000);
  const currentTz = currentRes.ok ? currentRes.stdout.trim() : null;

  if (!state.protection.originalTimezone && currentTz) {
    state.protection.originalTimezone = currentTz;
  }
  const backup = writeBackup('timezone', { originalTimezone: state.protection.originalTimezone || currentTz, targetTimezone: targetTzId });

  const setRes = await safeExec('tzutil.exe', ['/s', targetTzId], 3000);
  if (!setRes.ok) {
    return {
      ok: false,
      requiresAdmin: true,
      backupId: backup.id,
      previewCommand: `tzutil /s "${targetTzId}"`,
      error: `修改系统时区需要管理员权限 (${setRes.stderr || setRes.stdout || '拒绝访问'})`
    };
  }

  state.protection.appliedTimezone = targetTzId;
  state.protection.lastBackupId = backup.id;
  appendEvent(state, 'ok', 'system', '已对齐系统时区', `${currentTz || '未知'} → ${targetTzId}（可一键回滚）`);
  return { ok: true, previous: currentTz, current: targetTzId, backupId: backup.id };
}

export async function restoreWindowsTimezone(state) {
  const original = state.protection.originalTimezone;
  if (!original) {
    return { ok: false, error: '没有记录到修改前的原始时区' };
  }
  const setRes = await safeExec('tzutil.exe', ['/s', original], 3000);
  if (!setRes.ok) {
    return {
      ok: false,
      requiresAdmin: true,
      previewCommand: `tzutil /s "${original}"`,
      error: `恢复系统时区需要管理员权限 (${setRes.stderr || setRes.stdout})`
    };
  }
  state.protection.appliedTimezone = null;
  state.protection.originalTimezone = null;
  appendEvent(state, 'ok', 'system', '已回滚原始系统时区', `恢复为 ${original}`);
  return { ok: true, restored: original };
}

export function discoverInstalledBrowsers() {
  const localAppData = process.env.LOCALAPPDATA || '';
  const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
  const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';

  const candidates = [
    {
      id: 'chrome',
      name: 'Google Chrome',
      paths: [
        path.join(programFiles, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(programFilesX86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe')
      ]
    },
    {
      id: 'edge',
      name: 'Microsoft Edge',
      paths: [
        path.join(programFilesX86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(programFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe')
      ]
    },
    {
      id: 'brave',
      name: 'Brave Browser',
      paths: [
        path.join(programFiles, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(localAppData, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe')
      ]
    }
  ];

  const found = [];
  for (const c of candidates) {
    const hit = c.paths.find((p) => fs.existsSync(p));
    if (hit) found.push({ id: c.id, name: c.name, executablePath: hit });
  }
  return found;
}

export function launchManagedBrowser({ browserId = 'auto', platforms = ['claude'], proxyUrl = '', lang = 'en-US', state }) {
  const browsers = discoverInstalledBrowsers();
  if (browsers.length === 0) {
    return { ok: false, error: '未在常见路径找到 Chrome / Edge / Brave 可执行文件' };
  }
  const chosen = browserId === 'auto' ? browsers[0] : browsers.find((b) => b.id === browserId) || browsers[0];
  fs.mkdirSync(PROFILE_DIR, { recursive: true });

  const safeLang = /^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})?$/.test(lang) ? lang : 'en-US';
  const args = [
    `--user-data-dir=${PROFILE_DIR}`,
    `--lang=${safeLang}`,
    '--disable-quic',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--no-first-run',
    '--no-default-browser-check'
  ];

  if (proxyUrl && /^(https?|socks5?):\/\/[a-zA-Z0-9._:-]+$/i.test(proxyUrl)) {
    args.push(`--proxy-server=${proxyUrl}`);
  }

  const urls = (platforms || ['claude']).map((p) => PLATFORM_LAUNCH_URLS[p]).filter(Boolean);
  if (urls.length === 0) urls.push('https://claude.ai');
  args.push(...urls);

  const child = spawn(chosen.executablePath, args, {
    detached: true,
    stdio: 'ignore',
    windowsHide: false
  });
  child.unref();

  if (state) {
    state.protection.managedBrowserPid = child.pid || null;
    appendEvent(state, 'ok', 'protection', `已启动受管隔离浏览器 (${chosen.name})`, `Profile: ${PROFILE_DIR} | 参数: --lang=${safeLang} --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp`);
  }

  return {
    ok: true,
    browser: chosen,
    pid: child.pid || null,
    profileDir: PROFILE_DIR,
    flags: args
  };
}

export async function restoreFromBackupId(backupId, state) {
  const data = readBackup(backupId);
  if (!data) return { ok: false, error: '未找到指定备份文件' };

  const actions = [];
  if (typeof data.hostsContent === 'string') {
    try {
      fs.writeFileSync(HOSTS_PATH, data.hostsContent, 'utf8');
      const nowLocked = getHostsLockStatus().locked;
      state.protection.hostsLocked = nowLocked;
      if (!nowLocked) {
        await removeKillSwitchFirewall();
        await flushWindowsDnsCache();
      }
      actions.push('hosts 已从备份恢复');
    } catch (err) {
      return { ok: false, requiresAdmin: true, error: `恢复 hosts 需要管理员权限: ${err.message}` };
    }
  }
  if (data.originalTimezone && process.platform === 'win32') {
    const tzRes = await safeExec('tzutil.exe', ['/s', data.originalTimezone], 3000);
    if (tzRes.ok) {
      state.protection.appliedTimezone = null;
      actions.push(`时区已恢复为 ${data.originalTimezone}`);
    } else {
      return { ok: false, requiresAdmin: true, error: `恢复时区需要管理员权限: ${tzRes.stderr || tzRes.stdout}` };
    }
  }

  appendEvent(state, 'ok', 'protection', `已从备份 ${backupId} 恢复配置`, actions.join('；'));
  return { ok: true, actions };
}
