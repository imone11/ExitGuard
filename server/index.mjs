import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { ROOT_DIR, appendEvent, listBackups, loadState, pruneWindowEvents, recordWindowEvent, saveState } from './state.mjs';
import {
  detectTunAdapters,
  detectWindowsProxy,
  getPhysicalIpv4Interfaces,
  getPhysicalIpv6Interfaces,
  getSystemEnvironment,
  hasActiveTunInterfaceFast,
  runActiveNegativeProbes
} from './probes.mjs';
import { evaluateDrift, fetchExitIpInfo, fetchFastExitTrace, maskIp } from './exitMonitor.mjs';
import { generateClashRules } from './clashRules.mjs';
import { createGuardEngineState, stepGuardEngine } from './guardEngine.mjs';
import { getJournalSummary, markCleanShutdown, markSessionStarted } from './journal.mjs';
import { flushWebhookRetryQueue, getWebhookPublicConfig, saveWebhookConfig, sendWebhookAlert } from './webhookNotifier.mjs';
import {
  applyFirewallGuard,
  applyHostsLock,
  applyPerAppPhysicalAntiDirectGuard,
  applyPhysicalAntiDirectGuard,
  applyWindowsLocationAlignment,
  applyWindowsTimezone,
  discoverInstalledBrowsers,
  emergencyRestoreAll,
  enableWindowsFirewallProfiles,
  getAutoStartStatus,
  getCommonGeoLocations,
  getCommonWindowsTimezones,
  getHostsLockStatus,
  launchManagedBrowser,
  listActiveFirewallRules,
  prewarmDomainIpCache,
  removeFirewallGuard,
  removeHostsLock,
  restoreFromBackupId,
  restoreWindowsLocationAlignment,
  restoreWindowsTimezone,
  setAutoStartTask,
  terminateManagedAiGuiApps
} from './protection.mjs';
import { buildHealthReport, buildMarkdownPostmortem, inspectLocalAiClients } from './healthAudit.mjs';
import { cleanupManagedProcesses, discoverManagedApps, getManagedAppsSnapshot, setManagedAppIsolation } from './managedApps.mjs';
import { sanitizeBufferByName } from './metadataSanitizer.mjs';

const PORT = Number(process.env.ENVGUARD_PORT || 3880);
const HOST = '127.0.0.1';
const DIST_DIR = path.join(ROOT_DIR, 'dist');
const SESSION_TOKEN = crypto.randomBytes(24).toString('hex');
const APP_VERSION = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')).version || '2.2.2';
  } catch {
    return '2.2.2';
  }
})();
let boundPort = PORT;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

let state = loadState();
let guardState = createGuardEngineState();
let crashRecoveryNotice = null;
let lastProbes = null;
let lastClients = null;
let lastManagedApps = null;
let lastSystemEnv = null;
let lastFirewallRules = [];
let lastRealBrowserAudit = null;
let lastPlatformResults = {};
let monitorTimer = null;
let tunWatchdogTimer = null;
let webhookRetryTimer = null;
let lastFastTunUp = null;
let lastPhysicalIpSig = null;
let lastManagedTargetsSig = null;
let lastMsixSyncAt = 0;
let physicalRefreshInFlight = false;
let heartbeatInFlight = false;
let startupGuardPromise = null;
let desktopCallbacks = {
  onAlert: null,
  onStatusChange: null
};

function emitAlert(level, eventType, title, body = '') {
  if (state.settings.desktopNotifications && typeof desktopCallbacks.onAlert === 'function') {
    try {
      desktopCallbacks.onAlert({ level, eventType, title, body });
    } catch {
      // ignore desktop callback error
    }
  }
  // Fire remote Webhook notification asynchronously (respects webhook.json enabled flag & auto-redacts IP/hostname)
  sendWebhookAlert({ level, eventType, title, body }, { enqueueOnFail: true }).catch(() => {});
}

function getStatusSnapshot() {
  const hostsLocked = getHostsLockStatus().locked;
  const tunUp = lastFastTunUp !== null ? lastFastTunUp : hasActiveTunInterfaceFast().up;
  return {
    phase: hostsLocked && guardState.phase === 'ok' ? 'tripped' : guardState.phase,
    hostsLocked,
    tunUp,
    exitCountry: state.lastExit?.ok ? state.lastExit.countryCode : '',
    exitIpMasked: state.lastExit?.ok ? maskIp(state.lastExit.ip) : '',
    activeRulesCount: lastFirewallRules.length,
    lastReason: guardState.lastReason || '',
    protectionActive: Boolean(state.protection.active),
    persistAntiDirectOnExit: Boolean(state.settings.persistAntiDirectOnExit && state.settings.firewallPhysicalAntiDirect)
  };
}

function emitStatusChange() {
  if (typeof desktopCallbacks.onStatusChange === 'function') {
    try {
      desktopCallbacks.onStatusChange(getStatusSnapshot());
    } catch {
      // ignore desktop callback error
    }
  }
}

export function isAllowedLocalHost(hostHeader = '') {
  if (!hostHeader) return true;
  const hostOnly = String(hostHeader).trim().replace(/^\[|\]$/g, '').split(':')[0].toLowerCase();
  return hostOnly === '127.0.0.1' || hostOnly === 'localhost';
}

export function isAllowedOrigin(req, expectedPort = boundPort, allowViteDev = process.env.EXITGUARD_ALLOW_VITE_DEV === '1') {
  if (!isAllowedLocalHost(req.headers?.host || '')) return false;
  const origin = req.headers?.origin;
  if (!origin) return true;
  try {
    const u = new URL(origin);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') return false;
    const originPort = Number(u.port || (u.protocol === 'https:' ? 443 : 80));
    if (originPort === Number(expectedPort)) return true;
    if (allowViteDev && originPort === 5173) return true;
    return false;
  } catch {
    return false;
  }
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(data));
}

function readJsonBody(req, limitBytes = 20 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        req.destroy();
        reject(new Error('请求体过大（限制 20MB）'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('无效的 JSON 请求体'));
      }
    });
    req.on('error', reject);
  });
}

async function runExitCheckAndEvaluate(triggerSource = 'manual') {
  const [proxy, tun] = await Promise.all([detectWindowsProxy(), detectTunAdapters()]);
  const proxyForExit = tun.tunReady ? '' : proxy.effectiveProxyUrl;
  const allowDirect = tun.tunReady || !state.settings.noDirectFallback;
  const currentlyLocked = getHostsLockStatus().locked;
  const exitInfo = await fetchExitIpInfo(proxyForExit, {
    allowDirect,
    skipAiViewpoints: currentlyLocked
  });

  const prevTunReady = lastProbes?.tun?.tunReady;
  if (prevTunReady === true && tun.tunReady === false) {
    recordWindowEvent(state, 'tunDropEvents');
    appendEvent(state, 'risk', 'network', '检测到 TUN 虚拟网卡掉线', '虚拟网卡默认路由已失效，请检查代理客户端');
    emitAlert('risk', 'tun_drop', 'ExitGuard：检测到 TUN 虚拟网卡掉线', '代理虚拟网卡已失效，请检查代理客户端状态。');
  }

  const drift = evaluateDrift(exitInfo, state.settings.anchor, {
    failClosedRestricted: state.settings.failClosedRestricted !== false,
    checkViewpoints: !currentlyLocked,
    platformPolicies: state.settings.platformPolicies,
    activePlatforms: state.settings.platforms
  });
  lastPlatformResults = drift.platformResults || {};

  const step = stepGuardEngine(guardState, {
    drift,
    isLocked: currentlyLocked,
    tunHealthy: tun.tunReady || Boolean(proxy.effectiveProxyUrl),
    settings: state.settings
  });
  guardState = step.state;

  if (step.action === 'debounce_warn') {
    appendEvent(state, 'warn', 'drift', '出口异常进入防抖观察期（暂未熔断）', step.reason);
  } else if (step.action === 'alert') {
    recordWindowEvent(state, 'driftEvents');
    appendEvent(state, 'risk', 'drift', '触发出口漂移/受限告警', step.reason);
    emitAlert('warn', 'drift_alert', 'ExitGuard：出口漂移/受限告警', `${step.reason}（未启用自动硬熔断，请检查节点）`);
  } else if (step.action === 'trip') {
    recordWindowEvent(state, 'driftEvents');
    appendEvent(state, 'risk', 'drift', '触发出口漂移/受限告警', step.reason);
    // Surgical isolation: lock only the violated platform(s) when per-platform policy pinpointed them
    const targetPlatforms =
      Array.isArray(drift.violatedPlatforms) && drift.violatedPlatforms.length > 0
        ? drift.violatedPlatforms
        : state.settings.platforms;
    const lockRes = await applyHostsLock(targetPlatforms, state, {
      skipIfAlreadyLocked: true,
      proxyUrl: proxyForExit,
      allowDirect
    });
    let guiKilledCount = 0;
    if (state.settings.killGuiAppsOnTrip) {
      const killRes = await terminateManagedAiGuiApps(targetPlatforms, state);
      guiKilledCount = killRes.killed?.length || 0;
    }
    if (!lockRes.alreadyLocked) {
      appendEvent(
        state,
        lockRes.ok ? 'warn' : 'risk',
        'drift',
        lockRes.ok ? '硬熔断已自动合闸（防火墙秒断旧连接 + Per-App + hosts）' : '硬熔断合闸失败（需管理员权限）',
        lockRes.ok
          ? `${step.reason}；已锁定目标平台 [${targetPlatforms.join(',')}]${lockRes.killSwitchApplied ? ' 并掐断旧连接' : ''}${lockRes.perAppBlockedCount ? `，隔离 ${lockRes.perAppBlockedCount} 个桌面应用` : ''}${guiKilledCount ? `，已终止 ${guiKilledCount} 个受管 GUI 进程` : ''}`
          : lockRes.error
      );
      emitAlert(
        'risk',
        'trip',
        lockRes.ok ? 'ExitGuard：已自动触发硬熔断隔离' : 'ExitGuard：熔断合闸失败（需管理员权限）',
        lockRes.ok
          ? `${step.reason}。已隔离目标 [${targetPlatforms.join(',')}]${guiKilledCount ? ` 并终止 ${guiKilledCount} 个受管 GUI 进程` : ''}，切回合规节点后可自动或一键解除。`
          : `${step.reason}，但缺少管理员权限无法写入防火墙/hosts。`
      );
    }
    lastFirewallRules = await listActiveFirewallRules();
  } else if (step.action === 'auto_recover') {
    const unlockRes = await removeHostsLock(state);
    if (unlockRes.ok) {
      appendEvent(state, 'ok', 'drift', '回归合规自动解锁成功', step.reason);
      emitAlert(
        'ok',
        'auto_recover',
        'ExitGuard：出口已回归合规并自动恢复网络',
        `当前出口 ${exitInfo.countryCode || '--'} (${maskIp(exitInfo.ip)}) 已连续稳定通过校验，隔离已自动解除。`
      );
      lastFirewallRules = await listActiveFirewallRules();
    }
  }

  state.lastExit = exitInfo;
  if (exitInfo.ok) {
    state.exitHistory.push({
      at: exitInfo.fetchedAt,
      ip: exitInfo.ip,
      countryCode: exitInfo.countryCode,
      city: exitInfo.city,
      org: exitInfo.org,
      tunReady: tun.tunReady,
      drifted: drift.drifted,
      triggerSource
    });
    if (state.exitHistory.length > 120) state.exitHistory = state.exitHistory.slice(-120);
  }
  saveState(state);
  emitStatusChange();
  return { exitInfo, drift, guardStatus: guardState, tun, proxy };
}

async function runFullScan(platformsOverride) {
  const platforms = Array.isArray(platformsOverride) && platformsOverride.length > 0 ? platformsOverride : state.settings.platforms;
  const { exitInfo, drift } = await runExitCheckAndEvaluate('full-scan');
  const [systemEnv, activeProbes, localClients, firewallRules] = await Promise.all([
    getSystemEnvironment(),
    runActiveNegativeProbes(platforms, exitInfo.ok ? exitInfo.ip : '', {
      noDirectFallback: state.settings.noDirectFallback !== false
    }),
    inspectLocalAiClients(),
    listActiveFirewallRules()
  ]);
  const managedApps = await getManagedAppsSnapshot(firewallRules, { forceMsix: true });

  lastSystemEnv = systemEnv;
  lastProbes = activeProbes;
  lastClients = localClients;
  lastFirewallRules = firewallRules;
  lastManagedApps = managedApps;
  const hostsLock = getHostsLockStatus();
  emitStatusChange();

  return {
    scannedAt: new Date().toISOString(),
    systemEnv,
    exitInfo,
    drift,
    guardStatus: guardState,
    platformResults: lastPlatformResults,
    journal: getJournalSummary(),
    crashRecoveryNotice,
    aiDesktopApps: managedApps.apps
      .filter((a) => a.kind === 'desktop' && a.installed)
      .map((a) => ({ id: a.id, platform: a.platform, name: a.name, executablePath: a.executablePath })),
    managedApps,
    webhookConfig: getWebhookPublicConfig(),
    autoStart: await getAutoStartStatus(),
    activeProbes,
    localClients,
    hostsLock,
    firewallRules,
    realBrowserAudit: lastRealBrowserAudit,
    browsers: discoverInstalledBrowsers(),
    backups: listBackups(),
    state
  };
}

async function runFastHeartbeatCheck() {
  if (heartbeatInFlight) return;
  heartbeatInFlight = true;
  try {
    const fastTun = hasActiveTunInterfaceFast();
    let proxyForTrace = '';
    if (!fastTun.up) {
      const proxy = await detectWindowsProxy();
      proxyForTrace = proxy.effectiveProxyUrl;
    }
    const allowDirect = fastTun.up || !state.settings.noDirectFallback;
    const trace = await fetchFastExitTrace(proxyForTrace, { allowDirect });
    if (!trace.ok || !trace.ip) {
      const step = stepGuardEngine(guardState, {
        drift: { drifted: false, status: 'unverified', severity: 'none', reason: `轻量心跳未响应 (${trace.error || 'TIMEOUT'})，保持现状不误熔断` },
        isLocked: getHostsLockStatus().locked,
        tunHealthy: fastTun.up || Boolean(proxyForTrace),
        settings: state.settings
      });
      guardState = step.state;
      emitStatusChange();
      return;
    }

    const prevIp = state.lastExit?.ok ? state.lastExit.ip : '';
    const ipChanged = !prevIp || trace.ip !== prevIp;
    const lockedNow = getHostsLockStatus().locked;
    const needsConfirm = guardState.phase === 'debouncing' || guardState.phase === 'recovering' || lockedNow;

    if (ipChanged || needsConfirm) {
      await runExitCheckAndEvaluate(ipChanged ? 'fast-heartbeat-change' : 'fast-heartbeat-confirm');
      return;
    }

    // Even if IP didn't change since last check, still enforce anchor / per-platform policies / fail-closed restricted if currently drifted
    const drift = evaluateDrift(state.lastExit, state.settings.anchor, {
      failClosedRestricted: state.settings.failClosedRestricted !== false,
      checkViewpoints: !lockedNow,
      platformPolicies: state.settings.platformPolicies,
      activePlatforms: state.settings.platforms
    });
    if (drift.drifted && state.settings.driftHardCut && !lockedNow) {
      await runExitCheckAndEvaluate('fast-heartbeat-anchor');
    }
  } finally {
    heartbeatInFlight = false;
  }
}

async function runTunWatchdogTick() {
  const fast = hasActiveTunInterfaceFast();
  if (lastFastTunUp === null) {
    lastFastTunUp = fast.up;
    return;
  }
  if (lastFastTunUp === true && fast.up === false) {
    lastFastTunUp = false;
    recordWindowEvent(state, 'tunDropEvents');
    appendEvent(state, 'risk', 'network', '2 秒看门狗检测到 TUN 虚拟网卡掉线', '虚拟网卡已消失，请检查代理客户端');
    if (state.settings.driftHardCut) {
      const lockRes = await applyHostsLock(state.settings.platforms, state, {
        skipIfAlreadyLocked: true,
        allowDirect: false
      });
      if (state.settings.killGuiAppsOnTrip) {
        await terminateManagedAiGuiApps(state.settings.platforms, state);
      }
      if (!lockRes.alreadyLocked) {
        guardState = {
          ...guardState,
          phase: 'tripped',
          trippedAt: new Date().toISOString(),
          trippedReason: 'TUN 虚拟网卡掉线触发 2 秒看门狗硬熔断',
          lastReason: 'TUN 虚拟网卡掉线'
        };
        appendEvent(
          state,
          lockRes.ok ? 'warn' : 'risk',
          'drift',
          lockRes.ok ? 'TUN 掉线 2 秒内自动合闸硬熔断' : 'TUN 掉线自动合闸失败（需管理员权限）',
          lockRes.ok ? '已锁定 AI 域名 hosts 并通过防火墙/Per-App 掐断旧连接' : lockRes.error
        );
        emitAlert(
          'risk',
          'tun_drop_trip',
          lockRes.ok ? 'ExitGuard：TUN 掉线，2 秒内已自动熔断隔离' : 'ExitGuard：TUN 掉线（熔断需管理员权限）',
          lockRes.ok ? '已自动封锁 AI 域名与受管桌面应用出站，恢复代理后将自动验证并解锁。' : '检测到 TUN 虚拟网卡掉线，请立即检查代理客户端！'
        );
      }
      lastFirewallRules = await listActiveFirewallRules();
    } else {
      emitAlert('warn', 'tun_drop', 'ExitGuard：TUN 虚拟网卡掉线', '2 秒看门狗检测到代理虚拟网卡已消失，请检查代理软件。');
    }
    saveState(state);
    emitStatusChange();
  } else if (lastFastTunUp === false && fast.up === true) {
    lastFastTunUp = true;
    appendEvent(state, 'ok', 'network', `TUN 虚拟网卡已恢复 (${fast.name})`, `本地地址 ${fast.ipv4}`);
    saveState(state);
    emitStatusChange();
    // If locked and auto-recover is enabled, kick off an immediate compliance verification
    if (getHostsLockStatus().locked && state.settings.autoRecoverOnCompliant !== false) {
      runExitCheckAndEvaluate('tun-recovered-verify').catch(() => {});
    }
  }

  // Refresh physical-NIC anti-direct rules if local Wi-Fi/Ethernet IPv4 or public IPv6 changed (DHCP / SLAAC / sleep resume)
  const physV4 = getPhysicalIpv4Interfaces().map((i) => i.ip);
  const physV6 = getPhysicalIpv6Interfaces().map((i) => i.ip);
  const physSig = [...physV4, ...physV6].sort().join(',');
  if (lastPhysicalIpSig === null) {
    lastPhysicalIpSig = physSig;
  } else if (physSig !== lastPhysicalIpSig) {
    lastPhysicalIpSig = physSig;
    if (
      physSig &&
      !physicalRefreshInFlight &&
      state.protection.active &&
      state.settings.firewallPhysicalAntiDirect &&
      lastSystemEnv?.isAdmin
    ) {
      physicalRefreshInFlight = true;
      (async () => {
        try {
          const antiDirect = await applyPhysicalAntiDirectGuard(state.settings.platforms, {
            allowDirect: true
          });
          if (state.settings.firewallPerAppBlock && (antiDirect.physicalIps.length > 0 || antiDirect.physicalIpv6s.length > 0)) {
            await applyPerAppPhysicalAntiDirectGuard(state.settings.platforms, antiDirect.physicalIps, antiDirect.physicalIpv6s);
          }
          lastFirewallRules = await listActiveFirewallRules();
          appendEvent(state, 'info', 'protection', '检测到物理网卡 IP 变更，已自动刷新双栈防直连规则', `当前物理网卡: ${physSig}`);
          saveState(state);
          emitStatusChange();
        } finally {
          physicalRefreshInFlight = false;
        }
      })().catch(() => {
        physicalRefreshInFlight = false;
      });
    }
  }

  // Periodic MSIX / app target path check (every 60s): auto-refresh Per-App rules if Store app updated in background
  const nowMs = Date.now();
  if (
    nowMs - lastMsixSyncAt >= 60_000 &&
    !physicalRefreshInFlight &&
    state.protection.active &&
    state.settings.firewallPhysicalAntiDirect &&
    state.settings.firewallPerAppBlock &&
    lastSystemEnv?.isAdmin
  ) {
    lastMsixSyncAt = nowMs;
    (async () => {
      const catalog = await discoverManagedApps({ forceMsix: true });
      const sig = catalog
        .filter((a) => a.firewallSupported)
        .flatMap((a) => a.firewallTargets || [a.executablePath])
        .sort()
        .join('|');
      if (lastManagedTargetsSig === null) {
        lastManagedTargetsSig = sig;
      } else if (sig && sig !== lastManagedTargetsSig) {
        lastManagedTargetsSig = sig;
        physicalRefreshInFlight = true;
        try {
          const curV4 = [...new Set(getPhysicalIpv4Interfaces().map((i) => i.ip).filter(Boolean))];
          const curV6 = [...new Set(getPhysicalIpv6Interfaces().map((i) => i.ip).filter(Boolean))];
          await applyPerAppPhysicalAntiDirectGuard(state.settings.platforms, curV4, curV6);
          lastFirewallRules = await listActiveFirewallRules();
          appendEvent(state, 'info', 'protection', '检测到托管应用/商店版路径更新，已自动刷新 Per-App 防火墙规则', '');
          saveState(state);
          emitStatusChange();
        } finally {
          physicalRefreshInFlight = false;
        }
      }
    })().catch(() => {});
  }
}

function resetMonitorTimer() {
  if (monitorTimer) {
    clearInterval(monitorTimer);
    monitorTimer = null;
  }
  if (tunWatchdogTimer) {
    clearInterval(tunWatchdogTimer);
    tunWatchdogTimer = null;
  }
  if (webhookRetryTimer) {
    clearInterval(webhookRetryTimer);
    webhookRetryTimer = null;
  }

  // Always run zero-traffic 2-second local TUN watchdog
  lastFastTunUp = hasActiveTunInterfaceFast().up;
  tunWatchdogTimer = setInterval(() => {
    runTunWatchdogTick().catch(() => {});
  }, 2000);
  tunWatchdogTimer.unref();

  // Periodic persistent Webhook retry queue flush (every 60s)
  webhookRetryTimer = setInterval(() => {
    flushWebhookRetryQueue().catch(() => {});
  }, 60_000);
  webhookRetryTimer.unref();

  if (!state.settings.monitorEnabled) return;
  const ms = Math.max(5, Number(state.settings.monitorIntervalSec) || 10) * 1000;
  monitorTimer = setInterval(() => {
    runFastHeartbeatCheck().catch(() => {});
  }, ms);
  monitorTimer.unref();
}

function serveStatic(req, res, pathname) {
  if (!fs.existsSync(DIST_DIR)) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<h2>ExitGuard 出口卫士本地助手正在运行</h2><p>前端尚未构建，请运行 <code>npm run build</code> 或使用开发模式 <code>npm run dev</code> 访问 http://127.0.0.1:5173</p>');
    return;
  }
  const normalized = path.normalize(pathname === '/' ? '/index.html' : pathname).replace(/^(\.\.[/\\])+/, '');
  let filePath = path.join(DIST_DIR, normalized);
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(DIST_DIR, 'index.html');
  }
  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  if (!isAllowedOrigin(req) || req.headers['sec-fetch-site'] === 'cross-site') {
    sendJson(res, 403, { error: '禁止跨站或非授权本地端口访问' });
    return;
  }

  const origin = req.headers.origin;
  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-EnvGuard-Token');
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const urlObj = new URL(req.url || '/', `http://${HOST}:${PORT}`);
  const pathname = urlObj.pathname;

  if (!pathname.startsWith('/api/')) {
    serveStatic(req, res, pathname);
    return;
  }

  // Require session token on all mutating endpoints
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const provided = req.headers['x-envguard-token'];
    if (provided !== SESSION_TOKEN) {
      sendJson(res, 401, { error: '无效或缺失本机会话令牌 (X-EnvGuard-Token)' });
      return;
    }
  }

  try {
    if (req.method === 'GET' && pathname === '/api/session') {
      if (startupGuardPromise) {
        await startupGuardPromise.catch(() => {});
      }
      const systemEnv = lastSystemEnv || (await getSystemEnvironment());
      lastSystemEnv = systemEnv;
      if (!lastManagedApps) {
        lastManagedApps = await getManagedAppsSnapshot(lastFirewallRules);
      }
      state.driftEvents = pruneWindowEvents(state.driftEvents, 24);
      state.tunDropEvents = pruneWindowEvents(state.tunDropEvents, 24);
      state.driftCount = state.driftEvents.length;
      state.tunDropCount = state.tunDropEvents.length;
      sendJson(res, 200, {
        ok: true,
        token: SESSION_TOKEN,
        version: APP_VERSION,
        pid: process.pid,
        systemEnv,
        state,
        guardStatus: guardState,
        platformResults: lastPlatformResults,
        journal: getJournalSummary(),
        crashRecoveryNotice,
        aiDesktopApps: lastManagedApps.apps
          .filter((a) => a.kind === 'desktop' && a.installed)
          .map((a) => ({ id: a.id, platform: a.platform, name: a.name, executablePath: a.executablePath })),
        managedApps: lastManagedApps,
        webhookConfig: getWebhookPublicConfig(),
        autoStart: await getAutoStartStatus(),
        geoLocations: getCommonGeoLocations(),
        activeProbes: lastProbes,
        localClients: lastClients,
        firewallRules: lastFirewallRules,
        realBrowserAudit: lastRealBrowserAudit,
        hostsLock: getHostsLockStatus(),
        browsers: discoverInstalledBrowsers(),
        timezones: await getCommonWindowsTimezones(),
        backups: listBackups()
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/apps/status') {
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      const managedApps = await getManagedAppsSnapshot(firewallRules, { forceMsix: urlObj.searchParams.get('force') === '1' });
      lastManagedApps = managedApps;
      sendJson(res, 200, {
        ok: true,
        managedApps,
        firewallRules,
        aiDesktopApps: managedApps.apps
          .filter((a) => a.kind === 'desktop' && a.installed)
          .map((a) => ({ id: a.id, platform: a.platform, name: a.name, executablePath: a.executablePath }))
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/apps/cleanup') {
      const body = await readJsonBody(req);
      const scope = ['orphans', 'app', 'all'].includes(body.scope) ? body.scope : 'orphans';
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      const result = await cleanupManagedProcesses(
        { scope, appId: String(body.appId || ''), orphansOnly: Boolean(body.orphansOnly) },
        firewallRules,
        state
      );
      lastManagedApps = result.snapshot;
      sendJson(res, 200, { ...result, managedApps: result.snapshot, firewallRules, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/apps/isolate') {
      const body = await readJsonBody(req);
      const resIso = await setManagedAppIsolation(String(body.appId || ''), Boolean(body.block), state);
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      const managedApps = await getManagedAppsSnapshot(firewallRules);
      lastManagedApps = managedApps;
      emitStatusChange();
      sendJson(res, 200, { ...resIso, managedApps, firewallRules, journal: getJournalSummary(), state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/counters/reset') {
      state.driftEvents = [];
      state.tunDropEvents = [];
      state.driftCount = 0;
      state.tunDropCount = 0;
      appendEvent(state, 'info', 'network', '已清零漂移与掉线窗口计数', '');
      saveState(state);
      sendJson(res, 200, { ok: true, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/scan') {
      const body = await readJsonBody(req);
      if (body.browserHost === 'browser' && Array.isArray(body.browserSignals) && body.browserSignals.length > 0) {
        lastRealBrowserAudit = {
          sampledAt: new Date().toISOString(),
          riskCount: body.browserSignals.filter((s) => s.status === 'risk').length,
          warnCount: body.browserSignals.filter((s) => s.status === 'warn').length,
          okCount: body.browserSignals.filter((s) => s.status === 'ok').length,
          signals: body.browserSignals
        };
      }
      const result = await runFullScan(body.platforms);
      sendJson(res, 200, result);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/exit/check') {
      const result = await runExitCheckAndEvaluate('manual');
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      sendJson(res, 200, { ...result, hostsLock: getHostsLockStatus(), firewallRules, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/anchor') {
      const body = await readJsonBody(req);
      const mode = ['off', 'country', 'region', 'city', 'ip'].includes(body.mode) ? body.mode : 'off';
      if (mode === 'off') {
        state.settings.anchor = { mode: 'off', countryCode: '', region: '', city: '', ip: '', lockedAt: null };
        appendEvent(state, 'info', 'network', '已关闭出口锚定', '');
      } else {
        const src = body.exitInfo || state.lastExit;
        if (!src || !src.ok) {
          sendJson(res, 400, { error: '请先执行出口检测以获取当前出口信息' });
          return;
        }
        state.settings.anchor = {
          mode,
          countryCode: src.countryCode || '',
          region: src.region || '',
          city: src.city || '',
          ip: src.ip || '',
          lockedAt: new Date().toISOString()
        };
        appendEvent(state, 'ok', 'network', `已锁定出口锚点 (${mode})`, `${src.countryCode} / ${src.city || src.region} / ${src.ip}`);
      }
      saveState(state);
      sendJson(res, 200, { ok: true, anchor: state.settings.anchor, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/settings') {
      const body = await readJsonBody(req);
      if (Array.isArray(body.platforms)) {
        const valid = body.platforms.filter((p) => ['claude', 'openai', 'gemini'].includes(p));
        if (valid.length > 0) state.settings.platforms = valid;
      }
      if (typeof body.monitorEnabled === 'boolean') state.settings.monitorEnabled = body.monitorEnabled;
      if (typeof body.monitorIntervalSec === 'number') state.settings.monitorIntervalSec = Math.min(3600, Math.max(5, Math.round(body.monitorIntervalSec)));
      if (typeof body.autoSessionGuard === 'boolean') state.settings.autoSessionGuard = body.autoSessionGuard;
      if (typeof body.persistAntiDirectOnExit === 'boolean') state.settings.persistAntiDirectOnExit = body.persistAntiDirectOnExit;
      if (typeof body.keepLockOnExit === 'boolean') state.settings.keepLockOnExit = body.keepLockOnExit;
      if (typeof body.driftHardCut === 'boolean') state.settings.driftHardCut = body.driftHardCut;
      if (typeof body.failClosedRestricted === 'boolean') state.settings.failClosedRestricted = body.failClosedRestricted;
      if (typeof body.driftDebounceCount === 'number') state.settings.driftDebounceCount = Math.min(5, Math.max(1, Math.round(body.driftDebounceCount)));
      if (typeof body.autoRecoverOnCompliant === 'boolean') state.settings.autoRecoverOnCompliant = body.autoRecoverOnCompliant;
      if (typeof body.noDirectFallback === 'boolean') state.settings.noDirectFallback = body.noDirectFallback;
      if (typeof body.desktopNotifications === 'boolean') state.settings.desktopNotifications = body.desktopNotifications;
      if (typeof body.firewallQuic === 'boolean') state.settings.firewallQuic = body.firewallQuic;
      if (typeof body.firewallIpv6 === 'boolean') state.settings.firewallIpv6 = body.firewallIpv6;
      if (typeof body.firewallUdpLeak === 'boolean') state.settings.firewallUdpLeak = body.firewallUdpLeak;
      if (typeof body.firewallPhysicalAntiDirect === 'boolean') state.settings.firewallPhysicalAntiDirect = body.firewallPhysicalAntiDirect;
      if (typeof body.firewallPerAppBlock === 'boolean') state.settings.firewallPerAppBlock = body.firewallPerAppBlock;
      if (typeof body.killGuiAppsOnTrip === 'boolean') state.settings.killGuiAppsOnTrip = body.killGuiAppsOnTrip;
      if (body.platformPolicies && typeof body.platformPolicies === 'object') {
        for (const key of ['claude', 'openai', 'gemini']) {
          const incoming = body.platformPolicies[key];
          if (!incoming || typeof incoming !== 'object') continue;
          const prev = state.settings.platformPolicies?.[key] || { enabled: false, allowedCountries: [], allowedIps: [] };
          state.settings.platformPolicies[key] = {
            enabled: typeof incoming.enabled === 'boolean' ? incoming.enabled : prev.enabled,
            allowedCountries: Array.isArray(incoming.allowedCountries)
              ? [...new Set(incoming.allowedCountries.map((c) => String(c || '').trim().toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c)))]
              : prev.allowedCountries,
            allowedIps: Array.isArray(incoming.allowedIps)
              ? [...new Set(incoming.allowedIps.map((ip) => String(ip || '').trim()).filter(Boolean))]
              : prev.allowedIps
          };
        }
      }
      if (typeof body.proxyGroupName === 'string') state.settings.proxyGroupName = body.proxyGroupName.slice(0, 60);
      if (typeof body.maskSensitiveInReport === 'boolean') state.settings.maskSensitiveInReport = body.maskSensitiveInReport;
      saveState(state);
      resetMonitorTimer();
      emitStatusChange();
      sendJson(res, 200, { ok: true, settings: state.settings });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/clash-rules') {
      const body = await readJsonBody(req);
      const generated = generateClashRules({
        platforms: Array.isArray(body.platforms) ? body.platforms : state.settings.platforms,
        proxyGroup: body.proxyGroup || state.settings.proxyGroupName,
        blockQuic: body.blockQuic !== false,
        includeProcesses: body.includeProcesses !== false
      });
      sendJson(res, 200, generated);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/baseline/capture') {
      const body = await readJsonBody(req);
      state.baseline = {
        capturedAt: new Date().toISOString(),
        browserRiskCount: Number(body.browserRiskCount) || 0,
        browserWarnCount: Number(body.browserWarnCount) || 0,
        exitIp: state.lastExit?.ip || '',
        exitCountry: state.lastExit?.countryCode || '',
        tunReady: Boolean(lastProbes?.tun?.tunReady),
        ipv6Exposed: Boolean(lastProbes?.ipv6?.exposed),
        udp53Leaking: Boolean(lastProbes?.udp53?.cnResponded),
        stunMappedCount: lastProbes?.stun?.mappedIps?.length || 0,
        timezone: lastSystemEnv?.windowsTimezone || lastSystemEnv?.ianaTimezone || ''
      };
      appendEvent(state, 'info', 'protection', '已记录防护前基线快照', `高风险 ${state.baseline.browserRiskCount} 项 · 出口 ${state.baseline.exitCountry || '未知'}`);
      sendJson(res, 200, { ok: true, baseline: state.baseline });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/hosts-lock') {
      const body = await readJsonBody(req);
      const result = body.enable ? await applyHostsLock(state.settings.platforms, state) : await removeHostsLock(state);
      if (result.ok && !body.enable) {
        guardState = createGuardEngineState();
      }
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      emitStatusChange();
      sendJson(res, 200, { ...result, hostsLock: getHostsLockStatus(), firewallRules, guardStatus: guardState, journal: getJournalSummary(), state, backups: listBackups() });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/emergency-restore') {
      const body = await readJsonBody(req);
      const result = await emergencyRestoreAll(state, { restoreTimezone: body.restoreTimezone !== false, reason: 'manual' });
      guardState = createGuardEngineState();
      crashRecoveryNotice = null;
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      lastSystemEnv = await getSystemEnvironment();
      emitStatusChange();
      sendJson(res, 200, { ...result, hostsLock: getHostsLockStatus(), firewallRules, guardStatus: guardState, journal: getJournalSummary(), systemEnv: lastSystemEnv, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/enable-firewall-profiles') {
      const result = await enableWindowsFirewallProfiles();
      lastSystemEnv = await getSystemEnvironment();
      if (result.ok) {
        appendEvent(state, 'ok', 'protection', '已一键启用 Windows Defender 防火墙配置', '域/专用/公用配置文件已全部设为 ON');
      }
      sendJson(res, 200, { ...result, systemEnv: lastSystemEnv, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/firewall') {
      const body = await readJsonBody(req);
      const result = body.enable
        ? await applyFirewallGuard(
            {
              quic: body.quic ?? state.settings.firewallQuic,
              ipv6: body.ipv6 ?? state.settings.firewallIpv6,
              udpLeak: body.udpLeak ?? state.settings.firewallUdpLeak,
              physicalAntiDirect: body.physicalAntiDirect ?? state.settings.firewallPhysicalAntiDirect,
              perAppBlock: body.perAppBlock ?? state.settings.firewallPerAppBlock,
              platforms: state.settings.platforms
            },
            state
          )
        : await removeFirewallGuard(state);
      const activeRules = await listActiveFirewallRules();
      lastFirewallRules = activeRules;
      emitStatusChange();
      sendJson(res, 200, { ...result, activeRules, journal: getJournalSummary(), state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/timezone') {
      const body = await readJsonBody(req);
      const result = body.restore ? await restoreWindowsTimezone(state) : await applyWindowsTimezone(body.timezoneId, state);
      lastSystemEnv = await getSystemEnvironment();
      sendJson(res, 200, { ...result, systemEnv: lastSystemEnv, journal: getJournalSummary(), state, backups: listBackups() });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/location') {
      const body = await readJsonBody(req);
      const result = body.restore
        ? await restoreWindowsLocationAlignment(state)
        : await applyWindowsLocationAlignment({ geoId: body.geoId, denyLocationService: body.denyLocationService !== false }, state);
      lastSystemEnv = await getSystemEnvironment();
      sendJson(res, 200, { ...result, systemEnv: lastSystemEnv, journal: getJournalSummary(), state, backups: listBackups() });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/autostart') {
      const body = await readJsonBody(req);
      const result = await setAutoStartTask(Boolean(body.enable), state);
      const autoStart = await getAutoStartStatus();
      sendJson(res, 200, { ...result, autoStart, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/webhook/config') {
      const body = await readJsonBody(req);
      const webhookConfig = await saveWebhookConfig(body);
      appendEvent(
        state,
        'info',
        'system',
        '已更新 Webhook 远程告警配置',
        `${webhookConfig.provider} · ${webhookConfig.enabled ? '已启用' : '已停用'} (${webhookConfig.encryptionMode})`
      );
      sendJson(res, 200, { ok: true, webhookConfig, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/webhook/test') {
      const resTest = await sendWebhookAlert(
        {
          level: 'info',
          eventType: 'test',
          title: 'ExitGuard 远程告警通道测试',
          body: `测试消息发送成功 · 当前出口地区 ${state.lastExit?.countryCode || '未知'} (${maskIp(state.lastExit?.ip || '') || '--'})`
        },
        { force: true, enqueueOnFail: false }
      );
      sendJson(res, 200, { ...resTest, webhookConfig: getWebhookPublicConfig() });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/browser') {
      const body = await readJsonBody(req);
      const proxyUrl = lastProbes?.tun?.tunReady ? '' : body.proxyUrl || lastProbes?.proxy?.effectiveProxyUrl || '';
      const result = launchManagedBrowser({
        browserId: body.browserId || 'auto',
        platforms: body.platforms || state.settings.platforms,
        proxyUrl,
        lang: body.lang || 'en-US',
        state
      });
      sendJson(res, 200, { ...result, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/toggle') {
      const body = await readJsonBody(req);
      const enable = Boolean(body.enable);
      let details = [];
      if (enable) {
        const result = await activateProtectionSession({ source: 'manual' });
        details = result.details;
      } else {
        await removeFirewallGuard(state);
        if (state.protection.originalTimezone) {
          await restoreWindowsTimezone(state);
        }
        if (state.settings.keepLockOnExit) {
          const lock = await applyHostsLock(state.settings.platforms, state);
          details.push(lock.ok ? '已按配置合闸防误连硬熔断锁定' : '未以管理员运行，跳过防误连 hosts 合闸');
        }
        state.protection.active = false;
        state.protection.activatedAt = null;
        lastFirewallRules = await listActiveFirewallRules();
        appendEvent(state, 'info', 'protection', '已关闭环境防护并执行回滚', details.join('；') || '防火墙与临时配置已清理');
        saveState(state);
        emitStatusChange();
      }
      sendJson(res, 200, {
        ok: true,
        active: state.protection.active,
        details,
        hostsLock: getHostsLockStatus(),
        firewallRules: lastFirewallRules,
        state
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/backups/restore') {
      const body = await readJsonBody(req);
      const result = await restoreFromBackupId(body.backupId, state);
      sendJson(res, 200, { ...result, hostsLock: getHostsLockStatus(), state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/health-report') {
      const body = await readJsonBody(req);
      if (body.browserHost === 'browser' && Array.isArray(body.browserSignals) && body.browserSignals.length > 0) {
        lastRealBrowserAudit = {
          sampledAt: new Date().toISOString(),
          riskCount: body.browserSignals.filter((s) => s.status === 'risk').length,
          warnCount: body.browserSignals.filter((s) => s.status === 'warn').length,
          okCount: body.browserSignals.filter((s) => s.status === 'ok').length,
          signals: body.browserSignals
        };
      }
      if (!lastSystemEnv) lastSystemEnv = await getSystemEnvironment();
      if (!lastClients) lastClients = await inspectLocalAiClients();
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      const effectiveBrowserSignals = lastRealBrowserAudit?.signals || [];
      const effectiveBrowserHost = lastRealBrowserAudit ? 'browser' : 'electron';
      const report = buildHealthReport({
        state,
        systemEnv: lastSystemEnv,
        activeProbes: lastProbes,
        exitInfo: state.lastExit,
        localClients: lastClients,
        browserSignals: effectiveBrowserSignals,
        browserHost: effectiveBrowserHost,
        hostsLock: getHostsLockStatus(),
        firewallRules
      });
      const markdown = buildMarkdownPostmortem({
        report,
        exitInfo: state.lastExit,
        systemEnv: lastSystemEnv,
        browserHost: effectiveBrowserHost,
        maskSensitive: body.maskSensitive ?? state.settings.maskSensitiveInReport
      });
      sendJson(res, 200, { ok: true, report, markdown, realBrowserAudit: lastRealBrowserAudit });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/sanitize') {
      const body = await readJsonBody(req, 24 * 1024 * 1024);
      if (!body.base64 || typeof body.base64 !== 'string') {
        sendJson(res, 400, { error: '请提供待清洗的文件数据 (base64)' });
        return;
      }
      const rawBuf = Buffer.from(body.base64, 'base64');
      const result = sanitizeBufferByName(rawBuf, body.fileName || '');
      appendEvent(state, 'ok', 'audit', `完成文件元数据清洗 (${result.format})`, `${body.fileName || 'unnamed'} · 移除 ${result.removed.length} 项元数据`);
      sendJson(res, 200, {
        ok: true,
        format: result.format,
        originalBytes: result.originalBytes,
        cleanedBytes: result.cleanedBytes,
        savedBytes: result.savedBytes,
        wipedBytes: result.wipedBytes ?? result.savedBytes,
        removed: result.removed,
        cleanedBase64: result.output.toString('base64')
      });
      return;
    }

    sendJson(res, 404, { error: `未知接口: ${pathname}` });
  } catch (err) {
    sendJson(res, 500, { error: err.message || '本机助手内部错误' });
  }
});

function openBrowserUrl(url) {
  if (process.platform === 'win32') {
    execFile('cmd.exe', ['/c', 'start', '', url], { windowsHide: true }, () => {});
  }
}

async function activateProtectionSession({ source = 'manual', sysEnv = null } = {}) {
  const sys = sysEnv || lastSystemEnv || (await getSystemEnvironment());
  lastSystemEnv = sys;
  const details = [];

  if (sys.isAdmin) {
    if (getHostsLockStatus().locked) {
      const unlock = await removeHostsLock(state).catch((err) => ({ ok: false, error: err?.message || '解除失败' }));
      details.push(unlock.ok ? '已解除防误连锁定以放行受保护会话' : `解除锁定失败: ${unlock.error}`);
    }

    const fw = await applyFirewallGuard(
      {
        quic: state.settings.firewallQuic,
        ipv6: state.settings.firewallIpv6,
        udpLeak: state.settings.firewallUdpLeak,
        physicalAntiDirect: state.settings.firewallPhysicalAntiDirect,
        perAppBlock: state.settings.firewallPerAppBlock,
        platforms: state.settings.platforms
      },
      state
    );
    const appliedCount = Array.isArray(fw.applied) ? fw.applied.length : 0;
    if (fw.ok) {
      details.push(
        source === 'startup'
          ? `已自动启用 ${appliedCount} 条防火墙防漏流与双栈物理防直连规则${state.settings.persistAntiDirectOnExit ? '（退出/重启将保持物理防直连常驻）' : '，退出软件时将自动清除'}`
          : `防火墙规则已启用 (${appliedCount}条)`
      );
    } else if (appliedCount > 0) {
      details.push(`已启用 ${appliedCount} 条防火墙规则，部分规则写入失败 (${fw.error || '请检查系统防火墙服务'})`);
    } else {
      details.push(fw.error || '防火墙规则写入受限（已保留环境防护会话）');
    }

    lastFirewallRules = await listActiveFirewallRules().catch(() => []);
    const catalog = await discoverManagedApps().catch(() => []);
    lastManagedTargetsSig = catalog
      .filter((a) => a.firewallSupported)
      .flatMap((a) => a.firewallTargets || [a.executablePath])
      .sort()
      .join('|');
  } else {
    prewarmDomainIpCache(state.settings.platforms, { allowDirect: !state.settings.noDirectFallback }).catch(() => {});
    lastFirewallRules = await listActiveFirewallRules().catch(() => []);
    details.push(
      source === 'startup'
        ? '已自动进入环境防护守护会话；以管理员身份运行后将同步写入防火墙防漏流与物理网卡防直连规则'
        : '防火墙需管理员权限（已生成预览）'
    );
  }

  state.protection.active = true;
  state.protection.activatedAt = new Date().toISOString();
  saveState(state);
  appendEvent(
    state,
    sys.isAdmin ? 'ok' : 'info',
    'protection',
    source === 'startup' ? '打开软件已自动开启环境防护' : '已启动环境防护会话',
    details.join('；')
  );
  emitStatusChange();
  return { ok: true, isAdmin: sys.isAdmin, details, firewallRules: lastFirewallRules };
}

async function activateSessionGuardOnStartup() {
  const sys = await getSystemEnvironment();
  lastSystemEnv = sys;

  // WAL Crash-Recovery check: liquidate stale locks/rules from an unclean previous exit
  const journalStartup = markSessionStarted(process.pid);
  if (journalStartup.hadUncleanExit) {
    if (sys.isAdmin) {
      const recovered = await emergencyRestoreAll(state, { restoreTimezone: false, reason: 'crash-recovery' });
      crashRecoveryNotice = {
        at: new Date().toISOString(),
        previousPid: journalStartup.previousPid,
        pendingKinds: journalStartup.pendingEntries.map((e) => e.kind),
        actions: recovered.actions,
        ok: recovered.ok
      };
      emitAlert(
        'info',
        'crash_recovery',
        'ExitGuard：已自动清理上次异常退出的残留隔离',
        recovered.actions.join('；') || 'WAL 账本清算完成，网络状态已恢复干净。'
      );
    } else {
      crashRecoveryNotice = {
        at: new Date().toISOString(),
        previousPid: journalStartup.previousPid,
        pendingKinds: journalStartup.pendingEntries.map((e) => e.kind),
        actions: ['检测到上次异常退出可能残留规则，请以管理员身份运行或执行 emergency-restore.bat 清理'],
        ok: false
      };
    }
    // Re-mark current session active in journal after recovery sweep
    markSessionStarted(process.pid);
  }

  if (sys.firewallProfiles?.anyDisabled) {
    appendEvent(state, 'risk', 'protection', 'Windows 防火墙部分配置文件处于关闭状态', sys.firewallProfiles.summary);
    emitAlert('warn', 'firewall_disabled', 'ExitGuard：Windows 防火墙未完全开启', sys.firewallProfiles.summary);
  }

  // Auto-sync scheduled autostart path when running a newer portable EXE as admin
  if (sys.isAdmin) {
    getAutoStartStatus()
      .then((as) => {
        if (as.enabled && as.pathMismatch) {
          return setAutoStartTask(true, state);
        }
        return null;
      })
      .catch(() => {});
  }

  if (state.settings.autoSessionGuard === false) {
    prewarmDomainIpCache(state.settings.platforms, { allowDirect: !state.settings.noDirectFallback }).catch(() => {});
    emitStatusChange();
    return;
  }

  await activateProtectionSession({ source: 'startup', sysEnv: sys });
}

async function cleanupSessionGuardOnExit() {
  const keepPhysicalAntiDirect = Boolean(
    state.settings.persistAntiDirectOnExit && state.settings.firewallPhysicalAntiDirect
  );
  await removeFirewallGuard(state, true, { keepPhysicalAntiDirect }).catch(() => {});
  if (!state.settings.keepLockOnExit) {
    const lock = getHostsLockStatus();
    if (lock.locked) {
      await removeHostsLock(state).catch(() => {});
    }
  }
  markCleanShutdown();
  state.protection.active = false;
  state.protection.activatedAt = null;
  saveState(state);
}

export async function startEnvGuardServer({ port = PORT, openBrowser = false, onAlert = null, onStatusChange = null } = {}) {
  desktopCallbacks = { onAlert, onStatusChange };
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      if (err.code === 'EADDRINUSE' && port !== 0) {
        // Fallback to any free loopback port automatically (essential for desktop mode)
        server.listen(0, HOST);
        return;
      }
      reject(err);
    };

    server.once('error', onError);
    server.listen(port, HOST, async () => {
      server.removeListener('error', onError);
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      boundPort = actualPort;
      const url = `http://${HOST}:${actualPort}`;
      console.log(`[ExitGuard] 本机助手已启动: ${url}`);
      startupGuardPromise = activateSessionGuardOnStartup()
        .catch((err) => {
          console.error('[ExitGuard] 启动期自动开启环境防护失败:', err);
          appendEvent(state, 'warn', 'protection', '启动期自动开启环境防护遇到异常', err?.message || String(err));
        })
        .finally(() => {
          startupGuardPromise = null;
        });
      await startupGuardPromise;
      resetMonitorTimer();
      emitStatusChange();
      if (openBrowser) openBrowserUrl(url);
      resolve({
        url,
        port: actualPort,
        server,
        actions: {
          getStatus: () => getStatusSnapshot(),
          checkExitNow: () => runExitCheckAndEvaluate('tray'),
          emergencyRestore: async () => {
            const res = await emergencyRestoreAll(state, { restoreTimezone: true, reason: 'tray-restore' });
            guardState = createGuardEngineState();
            lastFirewallRules = await listActiveFirewallRules();
            emitStatusChange();
            emitAlert(
              res.ok ? 'ok' : 'warn',
              'tray_restore',
              res.ok ? 'ExitGuard：已一键解除熔断并恢复网络' : 'ExitGuard：部分恢复项需要管理员权限',
              res.actions.join('；') || res.errors.join('；') || '网络已恢复正常。'
            );
            return res;
          }
        },
        stop: async () => {
          if (monitorTimer) clearInterval(monitorTimer);
          if (tunWatchdogTimer) clearInterval(tunWatchdogTimer);
          if (webhookRetryTimer) clearInterval(webhookRetryTimer);
          await cleanupSessionGuardOnExit();
          await new Promise((r) => server.close(() => r()));
        }
      });
    });
  });
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  startEnvGuardServer({ port: PORT, openBrowser: process.argv.includes('--open') }).catch((err) => {
    console.error('[ExitGuard] 启动失败:', err);
    process.exit(1);
  });

  const handleShutdown = () => {
    if (monitorTimer) clearInterval(monitorTimer);
    if (tunWatchdogTimer) clearInterval(tunWatchdogTimer);
    if (webhookRetryTimer) clearInterval(webhookRetryTimer);
    cleanupSessionGuardOnExit().finally(() => process.exit(0));
  };
  process.on('SIGINT', handleShutdown);
  process.on('SIGTERM', handleShutdown);
}
