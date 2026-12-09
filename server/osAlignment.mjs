import fs from 'node:fs';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { PROFILE_DIR, ROOT_DIR, appendEvent, writeBackup } from './state.mjs';
import { clearJournalEntries, loadJournal, recordJournalEntry } from './journal.mjs';
import { COUNTRY_TO_WINDOWS_GEOID } from './exitMonitor.mjs';

const execFileAsync = promisify(execFile);

export const PLATFORM_LAUNCH_URLS = {
  claude: 'https://claude.ai',
  openai: 'https://chatgpt.com',
  gemini: 'https://gemini.google.com'
};

const AUTOSTART_TASK_NAME = 'ExitGuard_AutoStart';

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

export function getCommonGeoLocations() {
  return Object.entries(COUNTRY_TO_WINDOWS_GEOID).map(([countryCode, info]) => ({
    countryCode,
    geoId: info.geoId,
    label: info.label
  }));
}

export async function applyWindowsLocationAlignment({ geoId, denyLocationService = true }, state) {
  if (process.platform !== 'win32') {
    return { ok: false, error: '当前仅支持 Windows 系统地区与定位隐私对齐' };
  }
  const validGeoIds = new Set(Object.values(COUNTRY_TO_WINDOWS_GEOID).map((v) => v.geoId));
  const numericGeoId = Number(geoId);
  if (!Number.isInteger(numericGeoId) || !validGeoIds.has(numericGeoId)) {
    return { ok: false, error: `不支持的 Windows GeoID: ${geoId}` };
  }

  const readScript = `
    $hl = Get-WinHomeLocation -ErrorAction SilentlyContinue
    $c = (Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name Value -ErrorAction SilentlyContinue).Value
    @{ geoId = $hl.GeoId; homeLocation = $hl.HomeLocation; consent = $c } | ConvertTo-Json -Compress
  `;
  const beforeRes = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', readScript], 4000);
  let before = { geoId: null, homeLocation: '', consent: null };
  if (beforeRes.ok && beforeRes.stdout) {
    try {
      before = JSON.parse(beforeRes.stdout);
    } catch {
      // keep defaults
    }
  }

  if (state?.protection) {
    if (state.protection.originalGeoId === null && typeof before.geoId === 'number') {
      state.protection.originalGeoId = before.geoId;
    }
    if (state.protection.originalLocationConsent === null) {
      state.protection.originalLocationConsent = before.consent || '__UNSET__';
    }
  }

  const backup = writeBackup('location-alignment', {
    originalGeoId: state?.protection?.originalGeoId ?? before.geoId,
    originalLocationConsent: state?.protection?.originalLocationConsent ?? (before.consent || '__UNSET__'),
    targetGeoId: numericGeoId,
    denyLocationService: Boolean(denyLocationService)
  });

  recordJournalEntry('location_alignment', {
    originalGeoId: state?.protection?.originalGeoId ?? before.geoId,
    originalLocationConsent: state?.protection?.originalLocationConsent ?? (before.consent || '__UNSET__'),
    targetGeoId: numericGeoId,
    backupId: backup.id
  });

  const applyScript = [
    `Set-WinHomeLocation -GeoId ${numericGeoId}`,
    denyLocationService
      ? `New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Force | Out-Null; Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name Value -Value 'Deny'`
      : ''
  ]
    .filter(Boolean)
    .join('; ');

  const applyRes = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', applyScript], 4500);
  if (!applyRes.ok) {
    clearJournalEntries(['location_alignment']);
    return {
      ok: false,
      backupId: backup.id,
      error: `对齐系统地区/定位隐私失败: ${applyRes.stderr || applyRes.stdout || '执行失败'}`
    };
  }

  if (state?.protection) {
    state.protection.appliedGeoId = numericGeoId;
    state.protection.locationConsentDenied = Boolean(denyLocationService);
    state.protection.lastBackupId = backup.id;
  }
  if (state) {
    appendEvent(
      state,
      'ok',
      'system',
      '已对齐系统地区 (GeoID) 与定位隐私',
      `GeoID ${before.geoId ?? '未知'} → ${numericGeoId}${denyLocationService ? ' · 已关闭 Windows 定位服务访问 (Deny)' : ''}（可一键回滚）`
    );
  }
  return { ok: true, previousGeoId: before.geoId, currentGeoId: numericGeoId, denyLocationService: Boolean(denyLocationService), backupId: backup.id };
}

export async function restoreWindowsLocationAlignment(state) {
  if (process.platform !== 'win32') return { ok: false, error: '仅支持 Windows' };
  const journal = loadJournal();
  const entry = journal.entries.find((e) => e.kind === 'location_alignment');
  const origGeoId = state?.protection?.originalGeoId ?? entry?.meta?.originalGeoId ?? null;
  const origConsent = state?.protection?.originalLocationConsent ?? entry?.meta?.originalLocationConsent ?? null;

  if (origGeoId === null && origConsent === null) {
    return { ok: false, error: '没有记录到修改前的原始地区或定位配置' };
  }

  const cmds = [];
  if (typeof origGeoId === 'number' && Number.isInteger(origGeoId)) {
    cmds.push(`Set-WinHomeLocation -GeoId ${origGeoId}`);
  }
  if (origConsent === '__UNSET__') {
    cmds.push(`Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name Value -ErrorAction SilentlyContinue`);
  } else if (origConsent === 'Allow' || origConsent === 'Deny') {
    cmds.push(`Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name Value -Value '${origConsent}' -ErrorAction SilentlyContinue`);
  }

  const res = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmds.join('; ')], 4500);
  if (!res.ok) {
    return { ok: false, error: `恢复系统地区/定位配置失败: ${res.stderr || res.stdout}` };
  }

  clearJournalEntries(['location_alignment']);
  if (state?.protection) {
    state.protection.appliedGeoId = null;
    state.protection.originalGeoId = null;
    state.protection.originalLocationConsent = null;
    state.protection.locationConsentDenied = false;
  }
  if (state) {
    appendEvent(state, 'ok', 'system', '已回滚原始系统地区与定位权限', `GeoID 已恢复为 ${origGeoId ?? '原值'}`);
  }
  return { ok: true, restoredGeoId: origGeoId, restoredConsent: origConsent };
}

export function resolveAutostartCommand(env = process.env, fallbackExecPath = process.execPath, rootDir = ROOT_DIR) {
  const portableExe = typeof env?.PORTABLE_EXECUTABLE_FILE === 'string' ? env.PORTABLE_EXECUTABLE_FILE.trim() : '';
  const packagedExe = typeof env?.EXITGUARD_EXE_PATH === 'string' ? env.EXITGUARD_EXE_PATH.trim() : '';
  const exePath = portableExe || packagedExe;
  return exePath
    ? `"${exePath}" --autostart`
    : `"${fallbackExecPath}" "${path.join(rootDir, 'server', 'index.mjs')}"`;
}

export function isAutostartPathMismatched(registeredCmd = '', expectedCmd = '') {
  const norm = (s) => String(s || '').trim().replace(/\s+/g, ' ').toLowerCase();
  const a = norm(registeredCmd);
  const b = norm(expectedCmd);
  if (!a || !b) return false;
  return a !== b;
}

export async function getAutoStartStatus(env = process.env) {
  const expectedCommand = resolveAutostartCommand(env);
  if (process.platform !== 'win32') {
    return { supported: false, enabled: false, taskName: AUTOSTART_TASK_NAME, command: '', expectedCommand, pathMismatch: false };
  }
  const res = await safeExec('schtasks.exe', ['/Query', '/TN', AUTOSTART_TASK_NAME, '/FO', 'LIST', '/V'], 3500);
  if (!res.ok) {
    return { supported: true, enabled: false, taskName: AUTOSTART_TASK_NAME, command: '', expectedCommand, pathMismatch: false };
  }
  const cmdMatch = res.stdout.match(/(?:Task To Run|要运行的任务):\s*(.+)/i);
  const command = cmdMatch ? cmdMatch[1].trim() : '';
  return {
    supported: true,
    enabled: true,
    taskName: AUTOSTART_TASK_NAME,
    command,
    expectedCommand,
    pathMismatch: isAutostartPathMismatched(command, expectedCommand)
  };
}

export async function setAutoStartTask(enable, state = null) {
  if (process.platform !== 'win32') return { ok: false, error: '仅支持 Windows 计划任务开机自启' };
  if (!enable) {
    const delRes = await safeExec('schtasks.exe', ['/Delete', '/F', '/TN', AUTOSTART_TASK_NAME], 4000);
    const notFound = /cannot find|找不到|不存在/i.test(`${delRes.stdout} ${delRes.stderr}`);
    if (!delRes.ok && !notFound) {
      return {
        ok: false,
        requiresAdmin: true,
        previewCommand: `schtasks /Delete /F /TN "${AUTOSTART_TASK_NAME}"`,
        error: `关闭开机自启需要管理员权限 (${delRes.stderr || delRes.stdout})`
      };
    }
    if (state) appendEvent(state, 'info', 'system', '已关闭计划任务免 UAC 开机自启', `已移除任务 ${AUTOSTART_TASK_NAME}`);
    return { ok: true, enabled: false, taskName: AUTOSTART_TASK_NAME };
  }

  const taskRunCmd = resolveAutostartCommand();
  const createArgs = ['/Create', '/F', '/TN', AUTOSTART_TASK_NAME, '/SC', 'ONLOGON', '/RL', 'HIGHEST', '/TR', taskRunCmd];
  const res = await safeExec('schtasks.exe', createArgs, 4500);
  if (!res.ok) {
    return {
      ok: false,
      requiresAdmin: true,
      previewCommand: `schtasks ${createArgs.map((a) => (a.includes(' ') ? `"${a}"` : a)).join(' ')}`,
      error: `注册免 UAC 计划任务需要管理员权限 (${res.stderr || res.stdout || '拒绝访问'})`
    };
  }

  if (state) {
    appendEvent(state, 'ok', 'system', '已开启/同步计划任务免 UAC 开机自启', `登录时以最高权限自动启动: ${taskRunCmd}`);
  }
  return { ok: true, enabled: true, taskName: AUTOSTART_TASK_NAME, command: taskRunCmd };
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
  recordJournalEntry('timezone', { originalTimezone: state.protection.originalTimezone || currentTz, targetTimezone: targetTzId, backupId: backup.id });

  const setRes = await safeExec('tzutil.exe', ['/s', targetTzId], 3000);
  if (!setRes.ok) {
    clearJournalEntries(['timezone']);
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
  clearJournalEntries(['timezone']);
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
