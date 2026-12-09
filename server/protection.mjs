import fs from 'node:fs';
import path from 'node:path';
import dns from 'node:dns';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { appendEvent, readBackup, saveState, writeBackup } from './state.mjs';
import { getPhysicalIpv4Interfaces, getPhysicalIpv6Interfaces, httpsRequestViaOptionalProxy } from './probes.mjs';
import { isPublicRoutableIp } from './ipUtils.mjs';
import { clearJournalEntries, loadJournal, markCleanShutdown, recordJournalEntry } from './journal.mjs';
import { PER_APP_MANUAL_PREFIX, discoverManagedApps } from './managedApps.mjs';
import {
  PLATFORM_LAUNCH_URLS,
  applyWindowsLocationAlignment,
  applyWindowsTimezone,
  discoverInstalledBrowsers,
  getAutoStartStatus,
  getCommonGeoLocations,
  getCommonWindowsTimezones,
  isAutostartPathMismatched,
  launchManagedBrowser,
  resolveAutostartCommand,
  restoreWindowsLocationAlignment,
  restoreWindowsTimezone,
  setAutoStartTask
} from './osAlignment.mjs';

export {
  PLATFORM_LAUNCH_URLS,
  applyWindowsLocationAlignment,
  applyWindowsTimezone,
  discoverInstalledBrowsers,
  getAutoStartStatus,
  getCommonGeoLocations,
  getCommonWindowsTimezones,
  isAutostartPathMismatched,
  isPublicRoutableIp,
  launchManagedBrowser,
  resolveAutostartCommand,
  restoreWindowsLocationAlignment,
  restoreWindowsTimezone,
  setAutoStartTask
};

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
const PHYSICAL_ANTI_DIRECT_V6_RULE = 'ExitGuard_Block_Physical_Direct_AI_V6';
const PER_APP_PHYSICAL_PREFIX = 'ExitGuard_App_Physical_Direct_';
const PER_APP_KILLSWITCH_PREFIX = 'ExitGuard_App_KillSwitch_';
const cachedResolvedDomainIps = new Map();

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

async function resolveDomainViaDoh(domain, proxyUrl = '', allowDirect = true, recordType = 'A') {
  const expectedDnsType = recordType === 'AAAA' ? 28 : 1;
  const endpoints = [
    `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${recordType}`,
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${recordType}`
  ];
  for (const url of endpoints) {
    const res = await httpsRequestViaOptionalProxy(url, proxyUrl, 3000, 'GET', { allowDirect });
    if (!res.ok || !res.body) continue;
    try {
      const json = JSON.parse(res.body);
      const ips = (Array.isArray(json.Answer) ? json.Answer : [])
        .filter((a) => a && a.type === expectedDnsType && typeof a.data === 'string')
        .map((a) => a.data.trim())
        .filter(isPublicRoutableIp);
      if (ips.length > 0) return ips;
    } catch {
      // try next DoH endpoint
    }
  }
  return [];
}

export async function resolveDomainsToPublicIps(domains = [], { proxyUrl = '', allowDirect = true } = {}) {
  const v4Set = new Set();
  const v6Set = new Set();

  await Promise.all(
    domains.map(async (domain) => {
      const [r4, r6] = await Promise.all([
        resolveWithTimeout(() => dns.promises.resolve4(domain)),
        resolveWithTimeout(() => dns.promises.resolve6(domain))
      ]);
      let clean4 = (Array.isArray(r4) ? r4 : []).filter(isPublicRoutableIp);
      let clean6 = (Array.isArray(r6) ? r6 : []).filter(isPublicRoutableIp);

      // Under Clash/sing-box FakeIP (198.18.x.x) or locked hosts, local DNS yields no public IP -> fallback to DoH
      if (clean4.length === 0) {
        const doh4 = await resolveDomainViaDoh(domain, proxyUrl, allowDirect, 'A');
        if (doh4.length > 0) clean4 = doh4;
      }
      if (clean6.length === 0) {
        const doh6 = await resolveDomainViaDoh(domain, proxyUrl, allowDirect, 'AAAA');
        if (doh6.length > 0) clean6 = doh6;
      }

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

export async function prewarmDomainIpCache(platforms = ['claude', 'openai', 'gemini'], { proxyUrl = '', allowDirect = true } = {}) {
  const domains = [...new Set((platforms || ['claude', 'openai', 'gemini']).flatMap((p) => LOCK_DOMAINS_BY_PLATFORM[p] || []))];
  if (domains.length === 0) return { v4: [], v6: [] };
  return resolveDomainsToPublicIps(domains, { proxyUrl, allowDirect });
}

export async function removePerAppFirewallRules(prefix = 'ExitGuard_App_') {
  if (process.platform !== 'win32') return { ok: true, removed: 0 };
  const psScript = `$rules = Get-NetFirewallRule -DisplayName '${prefix}*' -ErrorAction SilentlyContinue; if ($rules) { $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Write-Output $rules.Count } else { Write-Output 0 }`;
  const res = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], 5000);
  if (res.ok) {
    return { ok: true, removed: Number(res.stdout) || 0 };
  }
  return { ok: false, removed: 0, error: res.stderr || res.stdout };
}

export async function applyPerAppPhysicalAntiDirectGuard(
  platforms = ['claude', 'openai', 'gemini'],
  physicalIps = [],
  physicalIpv6s = null
) {
  if (process.platform !== 'win32') return { ok: false, applied: [] };
  await removePerAppFirewallRules(PER_APP_PHYSICAL_PREFIX);
  const v6Ips = Array.isArray(physicalIpv6s)
    ? physicalIpv6s
    : [...new Set(getPhysicalIpv6Interfaces().map((i) => i.ip).filter(Boolean))];
  if (!physicalIps.length && !v6Ips.length) return { ok: false, applied: [] };

  const managed = await discoverManagedApps();
  // Include AI desktop GUIs (+ companion engines) and dedicated native CLI executables
  const apps = managed.filter(
    (a) => a.firewallSupported && (!platforms.length || platforms.includes(a.platform) || a.platform === 'other')
  );
  const applied = [];
  for (const app of apps) {
    const targets = Array.isArray(app.firewallTargets) && app.firewallTargets.length > 0 ? app.firewallTargets : [app.executablePath];
    for (let i = 0; i < targets.length; i++) {
      const targetExe = targets[i];
      const suffix = i === 0 ? '' : `__c${i}`;
      const baseName = `${PER_APP_PHYSICAL_PREFIX}${app.id}${suffix}`;
      const targetTag = i === 0 ? app.name : `${app.name} / ${path.basename(targetExe)}`;
      if (physicalIps.length > 0) {
        const res = await safeExec(
          'netsh.exe',
          [
            'advfirewall',
            'firewall',
            'add',
            'rule',
            `name=${baseName}`,
            'dir=out',
            'action=block',
            `program=${targetExe}`,
            `localip=${physicalIps.join(',')}`
          ],
          4000
        );
        if (res.ok) {
          applied.push({ name: baseName, label: `Per-App 物理网卡防直连 IPv4 (${targetTag})`, executablePath: targetExe });
        }
      }
      if (v6Ips.length > 0) {
        const v6RuleName = `${baseName}__v6`;
        const res6 = await safeExec(
          'netsh.exe',
          [
            'advfirewall',
            'firewall',
            'add',
            'rule',
            `name=${v6RuleName}`,
            'dir=out',
            'action=block',
            `program=${targetExe}`,
            `localip=${v6Ips.join(',')}`
          ],
          4000
        );
        if (res6.ok) {
          applied.push({ name: v6RuleName, label: `Per-App 物理网卡防直连 IPv6 (${targetTag})`, executablePath: targetExe });
        }
      }
    }
  }
  if (applied.length > 0) {
    recordJournalEntry('per_app_physical', { rules: applied.map((a) => a.name) });
  }
  return { ok: applied.length > 0, applied };
}

export async function applyPerAppKillSwitchFirewall(platforms = ['claude', 'openai', 'gemini']) {
  if (process.platform !== 'win32') return { ok: false, applied: [] };
  await removePerAppFirewallRules(PER_APP_KILLSWITCH_PREFIX);
  const managed = await discoverManagedApps();
  // Include AI desktop GUIs (+ companion engines) and dedicated native CLI executables
  const apps = managed.filter(
    (a) => a.firewallSupported && (!platforms.length || platforms.includes(a.platform) || a.platform === 'other')
  );
  if (apps.length === 0) return { ok: true, applied: [] };

  recordJournalEntry('per_app_killswitch', {
    apps: apps.map((a) => ({ id: a.id, name: a.name, ruleName: `${PER_APP_KILLSWITCH_PREFIX}${a.id}` }))
  });

  const applied = [];
  for (const app of apps) {
    const targets = Array.isArray(app.firewallTargets) && app.firewallTargets.length > 0 ? app.firewallTargets : [app.executablePath];
    for (let i = 0; i < targets.length; i++) {
      const targetExe = targets[i];
      const ruleName = i === 0 ? `${PER_APP_KILLSWITCH_PREFIX}${app.id}` : `${PER_APP_KILLSWITCH_PREFIX}${app.id}__c${i}`;
      const targetTag = i === 0 ? app.name : `${app.name} / ${path.basename(targetExe)}`;
      const res = await safeExec(
        'netsh.exe',
        ['advfirewall', 'firewall', 'add', 'rule', `name=${ruleName}`, 'dir=out', 'action=block', `program=${targetExe}`],
        4000
      );
      if (res.ok) {
        applied.push({ name: ruleName, label: `Per-App 硬熔断隔离 (${targetTag})` });
      }
    }
  }
  return { ok: applied.length > 0, applied };
}

export const ALLOWED_GUI_KILL_SPECS = [
  { image: 'claude.exe', platform: 'claude', name: 'Claude Desktop' },
  { image: 'ChatGPT.exe', platform: 'openai', name: 'ChatGPT Desktop' },
  { image: 'Codex.exe', platform: 'openai', name: 'Codex Desktop' },
  { image: 'Antigravity.exe', platform: 'gemini', name: 'Antigravity' }
];

const NEVER_KILL_IMAGES = new Set([
  'chrome.exe',
  'msedge.exe',
  'brave.exe',
  'firefox.exe',
  'node.exe',
  'cmd.exe',
  'powershell.exe',
  'pwsh.exe',
  'windowsterminal.exe',
  'wt.exe',
  'code.exe',
  'cursor.exe',
  'explorer.exe'
]);

/**
 * Pure strict whitelist filter: ONLY returns running AI Desktop GUI images for the targeted platforms.
 * NEVER matches browsers, shells, Node, or editors.
 */
export function filterSafeGuiKillTargets(runningImages = [], platforms = ['claude', 'openai', 'gemini']) {
  const platformSet = new Set(platforms || []);
  const runningLower = new Set((runningImages || []).map((n) => String(n || '').trim().toLowerCase()).filter(Boolean));
  const matched = [];
  for (const spec of ALLOWED_GUI_KILL_SPECS) {
    const lower = spec.image.toLowerCase();
    if (NEVER_KILL_IMAGES.has(lower)) continue;
    if (platformSet.size > 0 && !platformSet.has(spec.platform)) continue;
    if (runningLower.has(lower)) {
      matched.push(spec);
    }
  }
  return matched;
}

export async function terminateManagedAiGuiApps(platforms = ['claude', 'openai', 'gemini'], state = null) {
  if (process.platform !== 'win32') return { ok: true, killed: [], errors: [] };
  const listRes = await safeExec('tasklist.exe', ['/FO', 'CSV', '/NH'], 3500);
  if (!listRes.ok) return { ok: false, killed: [], errors: [listRes.stderr || 'tasklist 失败'] };

  const running = [];
  for (const line of listRes.stdout.split(/\r?\n/)) {
    const m = line.match(/^"([^"]+)"/);
    if (m) running.push(m[1]);
  }

  const targets = filterSafeGuiKillTargets(running, platforms);
  const killed = [];
  const errors = [];
  for (const spec of targets) {
    const res = await safeExec('taskkill.exe', ['/F', '/T', '/IM', spec.image], 4000);
    if (res.ok) {
      killed.push(spec);
    } else {
      errors.push(`${spec.name}: ${res.stderr || res.stdout}`);
    }
  }

  if (killed.length > 0 && state) {
    appendEvent(
      state,
      'warn',
      'protection',
      `熔断已终止 ${killed.length} 个受管 AI 桌面 GUI 进程（绝未触碰浏览器/终端）`,
      killed.map((k) => `${k.name} (${k.image})`).join('、')
    );
  }
  return { ok: errors.length === 0, killed, errors };
}

export async function enableWindowsFirewallProfiles() {
  if (process.platform !== 'win32') return { ok: false, error: '仅支持 Windows' };
  const res = await safeExec('netsh.exe', ['advfirewall', 'set', 'allprofiles', 'state', 'on'], 4500);
  if (!res.ok) {
    return {
      ok: false,
      requiresAdmin: true,
      previewCommand: 'netsh advfirewall set allprofiles state on',
      error: `开启 Windows 防火墙需要管理员权限 (${res.stderr || res.stdout || '拒绝访问'})`
    };
  }
  return { ok: true };
}

export async function flushWindowsDnsCache() {
  if (process.platform !== 'win32') return false;
  const res = await safeExec('ipconfig.exe', ['/flushdns'], 3500);
  return res.ok;
}

export async function applyKillSwitchFirewall(ips = { v4: [], v6: [] }) {
  if (process.platform !== 'win32') return { ok: false, rulesApplied: 0 };
  await removeKillSwitchFirewall();

  if ((ips.v4 && ips.v4.length > 0) || (ips.v6 && ips.v6.length > 0)) {
    recordJournalEntry('killswitch_firewall', { v4Count: ips.v4?.length || 0, v6Count: ips.v6?.length || 0 });
  }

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
  const results = await Promise.all(
    [KILLSWITCH_V4_RULE, KILLSWITCH_V6_RULE, ...LEGACY_KILLSWITCH_RULES].map((name) =>
      safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`], 3500)
    )
  );
  for (const res of results) {
    if (res.ok) removed++;
  }
  const perAppRes = await removePerAppFirewallRules(PER_APP_KILLSWITCH_PREFIX);
  removed += perAppRes.removed || 0;
  clearJournalEntries(['killswitch_firewall', 'per_app_killswitch']);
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

export async function applyHostsLock(platforms, state, { skipIfAlreadyLocked = false, proxyUrl = '', allowDirect = true } = {}) {
  const domains = [...new Set((platforms || ['claude', 'openai', 'gemini']).flatMap((p) => LOCK_DOMAINS_BY_PLATFORM[p] || []))];
  const currentStatus = getHostsLockStatus();
  if (skipIfAlreadyLocked && currentStatus.locked) {
    return { ok: true, locked: true, alreadyLocked: true, domains: currentStatus.lockedDomains };
  }

  // Resolve real destination IPs BEFORE locking hosts so firewall can instantly drop already-open Chrome TCP/QUIC sockets
  const resolvedIps = await resolveDomainsToPublicIps(domains, { proxyUrl, allowDirect });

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
  // WAL: write intent BEFORE mutating OS hosts/firewall
  recordJournalEntry('hosts_lock', { domains, backupId: backup.id });
  const nextContent = stripLockBlock(originalContent) + '\n' + blockLines.join('\r\n') + '\r\n';

  try {
    fs.writeFileSync(HOSTS_PATH, nextContent, 'utf8');
    const enablePerApp = state?.settings?.firewallPerAppBlock !== false;
    const [fwRes, perAppRes, dnsFlushed] = await Promise.all([
      applyKillSwitchFirewall(resolvedIps),
      enablePerApp ? applyPerAppKillSwitchFirewall(platforms) : Promise.resolve({ ok: true, applied: [] }),
      flushWindowsDnsCache()
    ]);
    if (state?.protection) {
      state.protection.hostsLocked = true;
      state.protection.lastBackupId = backup.id;
    }
    const totalBlockedIps = resolvedIps.v4.length + resolvedIps.v6.length;
    const perAppCount = perAppRes.applied?.length || 0;
    if (state) {
      appendEvent(
        state,
        'warn',
        'protection',
        '已启用防误连硬熔断（防火墙秒断旧连接 + hosts）',
        `已阻断 ${domains.length} 个域名${fwRes.ok ? `，防火墙同步封锁 ${totalBlockedIps} 个活动目标 IP` : ''}${perAppCount > 0 ? ` 及 ${perAppCount} 个 AI 桌面应用` : ''}${dnsFlushed ? '，已刷新系统 DNS 缓存' : ''}，备份 ID: ${backup.id}`
      );
    }
    return {
      ok: true,
      locked: true,
      domains,
      blockedIps: resolvedIps,
      killSwitchApplied: fwRes.ok,
      perAppBlockedCount: perAppCount,
      dnsFlushed,
      backupId: backup.id
    };
  } catch (err) {
    clearJournalEntries(['hosts_lock']);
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
    clearJournalEntries(['hosts_lock']);
    if (state?.protection) state.protection.hostsLocked = false;
    if (state) {
      appendEvent(
        state,
        'ok',
        'protection',
        '已解除防误连硬熔断锁定',
        `已恢复 hosts${fwRes.removed > 0 ? `并移除 ${fwRes.removed} 条熔断防火墙规则` : ''}${dnsFlushed ? '，已刷新系统 DNS 缓存' : ''}`
      );
    }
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
  const [r4, r6] = await Promise.all([
    safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${PHYSICAL_ANTI_DIRECT_V4_RULE}`], 3500),
    safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${PHYSICAL_ANTI_DIRECT_V6_RULE}`], 3500)
  ]);
  return { ok: true, removed: (r4.ok ? 1 : 0) + (r6.ok ? 1 : 0) };
}

export async function applyPhysicalAntiDirectGuard(platforms = ['claude', 'openai', 'gemini'], { proxyUrl = '', allowDirect = true } = {}) {
  if (process.platform !== 'win32') return { ok: false, blockedIpCount: 0, blockedIpv6Count: 0, physicalIps: [], physicalIpv6s: [] };
  await removePhysicalAntiDirectGuard();

  const physicalIps = [...new Set(getPhysicalIpv4Interfaces().map((i) => i.ip).filter(Boolean))];
  const physicalIpv6s = [...new Set(getPhysicalIpv6Interfaces().map((i) => i.ip).filter(Boolean))];
  if (physicalIps.length === 0 && physicalIpv6s.length === 0) {
    return { ok: false, blockedIpCount: 0, blockedIpv6Count: 0, physicalIps: [], physicalIpv6s: [] };
  }

  const domains = [...new Set((platforms || ['claude', 'openai', 'gemini']).flatMap((p) => LOCK_DOMAINS_BY_PLATFORM[p] || []))];
  const resolved = await resolveDomainsToPublicIps(domains, { proxyUrl, allowDirect });
  if (resolved.v4.length === 0 && resolved.v6.length === 0) {
    return { ok: false, blockedIpCount: 0, blockedIpv6Count: 0, physicalIps, physicalIpv6s };
  }

  let v4Ok = false;
  let v6Ok = false;
  let lastError = '';
  if (physicalIps.length > 0 && resolved.v4.length > 0) {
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
      8000
    );
    v4Ok = res.ok;
    if (!res.ok) lastError = res.stderr || res.stdout || 'IPv4 规则执行失败';
  }
  if (physicalIpv6s.length > 0 && resolved.v6.length > 0) {
    const res6 = await safeExec(
      'netsh.exe',
      [
        'advfirewall',
        'firewall',
        'add',
        'rule',
        `name=${PHYSICAL_ANTI_DIRECT_V6_RULE}`,
        'dir=out',
        'action=block',
        `localip=${physicalIpv6s.join(',')}`,
        `remoteip=${resolved.v6.join(',')}`
      ],
      8000
    );
    v6Ok = res6.ok;
    if (!res6.ok && !lastError) lastError = res6.stderr || res6.stdout || 'IPv6 规则执行失败';
  }

  return {
    ok: v4Ok || v6Ok,
    v4Ok,
    v6Ok,
    blockedIpCount: v4Ok ? resolved.v4.length : 0,
    blockedIpv6Count: v6Ok ? resolved.v6.length : 0,
    physicalIps,
    physicalIpv6s,
    error: v4Ok || v6Ok ? '' : lastError || '执行失败'
  };
}

export async function listActiveFirewallRules() {
  if (process.platform !== 'win32') return [];
  const labelMap = new Map([
    ...Object.entries(FIREWALL_RULE_SPECS).map(([key, spec]) => [spec.name, { key, label: spec.label }]),
    [PHYSICAL_ANTI_DIRECT_V4_RULE, { key: 'physicalAntiDirect', label: '0ms 物理网卡防直连 AI IPv4（禁止绕过 TUN 直出）' }],
    [PHYSICAL_ANTI_DIRECT_V6_RULE, { key: 'physicalAntiDirectV6', label: '0ms 物理网卡防直连 AI IPv6（双栈防绕过）' }],
    [KILLSWITCH_V4_RULE, { key: 'killswitchV4', label: '硬熔断目标 IPv4 出站阻断（掐断旧连接）' }],
    [KILLSWITCH_V6_RULE, { key: 'killswitchV6', label: '硬熔断目标 IPv6 出站阻断（掐断旧连接）' }]
  ]);

  // Fast single-call PowerShell query (includes dynamic Per-App rules)
  const psRes = await safeExec(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', "Get-NetFirewallRule -DisplayName 'ExitGuard_*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName"],
    4500
  );
  if (psRes.ok) {
    const names = [...new Set(psRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean))];
    return names.map((name) => {
      const known = labelMap.get(name);
      if (known) return { key: known.key, name, label: known.label };
      if (name.startsWith(PER_APP_PHYSICAL_PREFIX)) {
        return { key: 'perAppPhysical', name, label: `Per-App 物理网卡防直连 (${name.slice(PER_APP_PHYSICAL_PREFIX.length)})` };
      }
      if (name.startsWith(PER_APP_KILLSWITCH_PREFIX)) {
        return { key: 'perAppKillswitch', name, label: `Per-App 硬熔断隔离 (${name.slice(PER_APP_KILLSWITCH_PREFIX.length)})` };
      }
      if (name.startsWith(PER_APP_MANUAL_PREFIX)) {
        return { key: 'perAppManual', name, label: `Per-App 手动出站隔离 (${name.slice(PER_APP_MANUAL_PREFIX.length)})` };
      }
      return { key: 'custom', name, label: name };
    });
  }

  // Fallback: parallel netsh probes
  const allSpecs = [...labelMap.entries()].map(([name, info]) => ({ name, ...info }));
  const checks = await Promise.all(
    allSpecs.map(async (spec) => {
      const res = await safeExec('netsh.exe', ['advfirewall', 'firewall', 'show', 'rule', `name=${spec.name}`], 3000);
      if (res.ok && res.stdout && !/No rules match|没有与指定标准相匹配的规则/i.test(res.stdout)) {
        return { key: spec.key, name: spec.name, label: spec.label };
      }
      return null;
    })
  );
  return checks.filter(Boolean);
}

export async function applyFirewallGuard(
  { quic = true, ipv6 = false, udpLeak = true, physicalAntiDirect = true, perAppBlock = true, platforms = ['claude', 'openai', 'gemini'], proxyUrl = '', allowDirect = true },
  state
) {
  const selected = [];
  if (quic) selected.push(FIREWALL_RULE_SPECS.quic);
  if (ipv6) selected.push(FIREWALL_RULE_SPECS.ipv6);
  if (udpLeak) selected.push(FIREWALL_RULE_SPECS.udpLeak);

  const previewCommands = selected.map((s) => `netsh ${s.args.join(' ')}`);
  if (process.platform !== 'win32') {
    return { ok: false, error: '当前非 Windows 平台，仅提供命令预览', previewCommands };
  }

  // WAL: record intent BEFORE mutating OS firewall
  recordJournalEntry('firewall_guard', {
    rules: selected.map((s) => s.name),
    physicalAntiDirect,
    perAppBlock
  });

  // First clean previous managed rules to avoid duplicates
  await removeFirewallGuard(state, true);
  // Re-record WAL after clean step
  recordJournalEntry('firewall_guard', {
    rules: selected.map((s) => s.name),
    physicalAntiDirect,
    perAppBlock
  });

  const applied = [];
  const failed = [];
  const ruleResults = await Promise.all(selected.map((spec) => safeExec('netsh.exe', spec.args, 8000).then((res) => ({ spec, res }))));
  for (const { spec, res } of ruleResults) {
    if (res.ok) {
      applied.push({ name: spec.name, label: spec.label });
    } else {
      failed.push({ name: spec.name, error: res.stderr || res.stdout || '执行失败' });
    }
  }

  if (physicalAntiDirect && failed.length === 0) {
    const antiDirect = await applyPhysicalAntiDirectGuard(platforms, { proxyUrl, allowDirect });
    if (antiDirect.v4Ok) {
      applied.push({
        name: PHYSICAL_ANTI_DIRECT_V4_RULE,
        label: `0ms 物理网卡防直连 AI IPv4 (${antiDirect.physicalIps.join(',')} → 阻断 ${antiDirect.blockedIpCount} 个目标 IP)`
      });
    }
    if (antiDirect.v6Ok) {
      applied.push({
        name: PHYSICAL_ANTI_DIRECT_V6_RULE,
        label: `0ms 物理网卡防直连 AI IPv6 (${antiDirect.physicalIpv6s.length} 个公网 IPv6 → 阻断 ${antiDirect.blockedIpv6Count} 个目标 IPv6)`
      });
    }
    if (perAppBlock && (antiDirect.physicalIps.length > 0 || antiDirect.physicalIpv6s.length > 0)) {
      const perApp = await applyPerAppPhysicalAntiDirectGuard(platforms, antiDirect.physicalIps, antiDirect.physicalIpv6s);
      for (const a of perApp.applied) {
        applied.push({ name: a.name, label: a.label });
      }
    }
  }

  if (state?.protection) state.protection.firewallRules = applied.map((a) => a.name);
  if (state) saveState(state);

  if (failed.length > 0) {
    if (applied.length === 0) clearJournalEntries(['firewall_guard', 'per_app_physical']);
    return {
      ok: false,
      requiresAdmin: true,
      applied,
      failed,
      previewCommands,
      error: '应用 Windows 防火墙规则需要以管理员身份运行本助手（或复制下方命令在管理员终端执行）'
    };
  }

  if (state) {
    appendEvent(state, 'ok', 'protection', '已应用 Windows 防火墙网络加固', applied.map((a) => a.label).join('；') || '无规则启用');
  }
  return { ok: true, applied, previewCommands };
}

export async function removeFirewallGuard(state, silent = false, { keepPhysicalAntiDirect = false } = {}) {
  if (process.platform !== 'win32') return { ok: true, removed: [], preserved: [] };
  const removed = [];
  const errors = [];
  const namesToDelete = [
    ...Object.values(FIREWALL_RULE_SPECS).map((s) => s.name),
    ...(keepPhysicalAntiDirect ? [] : [PHYSICAL_ANTI_DIRECT_V4_RULE, PHYSICAL_ANTI_DIRECT_V6_RULE]),
    ...LEGACY_FIREWALL_RULE_NAMES
  ];
  const delResults = await Promise.all(
    namesToDelete.map((ruleName) =>
      safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}`], 6000).then((res) => ({ ruleName, res }))
    )
  );
  for (const { ruleName, res } of delResults) {
    if (res.ok) {
      removed.push(ruleName);
    } else if (!/No rules match|没有与指定标准相匹配的规则/i.test(`${res.stdout} ${res.stderr}`)) {
      errors.push({ name: ruleName, error: res.stderr || res.stdout });
    }
  }
  if (!keepPhysicalAntiDirect) {
    const perAppRemoved = await removePerAppFirewallRules(PER_APP_PHYSICAL_PREFIX);
    if (perAppRemoved.removed > 0) {
      removed.push(`${PER_APP_PHYSICAL_PREFIX}* (${perAppRemoved.removed})`);
    }
  }
  clearJournalEntries(['firewall_guard', 'per_app_physical']);
  const preserved = [];
  if (state?.protection) {
    if (keepPhysicalAntiDirect) {
      const kept = (state.protection.firewallRules || []).filter(
        (name) =>
          name === PHYSICAL_ANTI_DIRECT_V4_RULE ||
          name === PHYSICAL_ANTI_DIRECT_V6_RULE ||
          String(name).startsWith(PER_APP_PHYSICAL_PREFIX)
      );
      state.protection.firewallRules = kept;
      preserved.push(...kept);
    } else {
      state.protection.firewallRules = [];
    }
  }
  if (state) saveState(state);
  if (!silent && state) {
    appendEvent(
      state,
      'info',
      'protection',
      keepPhysicalAntiDirect ? '已清理临时防火墙规则（保留物理防直连常驻）' : '已清理 ExitGuard 防火墙规则',
      keepPhysicalAntiDirect
        ? `移除 ${removed.length} 条会话规则，保留 ${preserved.length} 条物理防直连规则`
        : `移除 ${removed.length} 条托管规则`
    );
  }
  return { ok: errors.length === 0, removed, preserved, errors };
}

/**
 * Idempotent zero-residue full restore shared across UI, Tray, crash-recovery startup, and CLI --restore.
 */
export async function emergencyRestoreAll(state = null, { restoreTimezone = true, reason = 'manual' } = {}) {
  const actions = [];
  const errors = [];

  // 1. Remove ALL ExitGuard_* and legacy EnvGuardWB_* firewall rules in one fast sweep
  if (process.platform === 'win32') {
    const psSweep = `$r = Get-NetFirewallRule -DisplayName 'ExitGuard_*','EnvGuardWB_*' -ErrorAction SilentlyContinue; if ($r) { $r | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Write-Output $r.Count } else { Write-Output 0 }`;
    const psRes = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psSweep], 6000);
    if (psRes.ok) {
      const count = Number(psRes.stdout) || 0;
      if (count > 0) actions.push(`已移除 ${count} 条 ExitGuard 防火墙规则`);
    } else {
      await removeFirewallGuard(state, true);
      await removeKillSwitchFirewall();
      actions.push('已尝试通过 netsh 清理 ExitGuard 防火墙规则');
    }
  }

  // 2. Unlock hosts if locked + flush DNS
  const lockStatus = getHostsLockStatus();
  if (lockStatus.locked) {
    const unlock = await removeHostsLock(state);
    if (unlock.ok) {
      actions.push(`已清除 hosts 锁定区块 (${lockStatus.lockedDomains.length} 域名) 并刷新 DNS`);
    } else {
      errors.push(unlock.error || '解除 hosts 锁定失败');
    }
  } else {
    await flushWindowsDnsCache();
  }

  // 3. Optionally restore timezone & location alignment from state or WAL journal
  if (restoreTimezone && process.platform === 'win32') {
    const journal = loadJournal();
    const tzEntry = journal.entries.find((e) => e.kind === 'timezone');
    const origTz = state?.protection?.originalTimezone || tzEntry?.meta?.originalTimezone || '';
    if (origTz) {
      const setRes = await safeExec('tzutil.exe', ['/s', origTz], 3000);
      if (setRes.ok) {
        if (state?.protection) {
          state.protection.appliedTimezone = null;
          state.protection.originalTimezone = null;
        }
        actions.push(`系统时区已恢复为 ${origTz}`);
      } else {
        errors.push(`恢复时区失败: ${setRes.stderr || setRes.stdout}`);
      }
    }
    const locEntry = journal.entries.find((e) => e.kind === 'location_alignment');
    if (state?.protection?.originalGeoId !== null || locEntry) {
      const locRes = await restoreWindowsLocationAlignment(state);
      if (locRes.ok) {
        actions.push(`系统地区与定位权限已恢复 (GeoID ${locRes.restoredGeoId ?? '原值'})`);
      }
    }
  }

  // 4. Clear WAL journal and update state
  if (errors.length === 0) {
    clearJournalEntries([]);
    markCleanShutdown();
  }
  if (state?.protection) {
    state.protection.active = false;
    state.protection.activatedAt = null;
    state.protection.hostsLocked = getHostsLockStatus().locked;
    state.protection.firewallRules = [];
    if (state) {
      appendEvent(
        state,
        errors.length === 0 ? 'ok' : 'warn',
        'protection',
        reason === 'crash-recovery' ? 'WAL 启动自愈：已自动清理上次异常退出的残留隔离' : '已执行一键零残留全量恢复',
        actions.join('；') || (errors.length ? errors.join('；') : '当前系统无残留规则或锁定')
      );
    }
  }

  return {
    ok: errors.length === 0,
    actions,
    errors,
    hostsLocked: getHostsLockStatus().locked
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
