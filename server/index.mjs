import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { ROOT_DIR, appendEvent, listBackups, loadState, pruneWindowEvents, recordWindowEvent, saveState } from './state.mjs';
import { detectTunAdapters, detectWindowsProxy, getSystemEnvironment, hasActiveTunInterfaceFast, runActiveNegativeProbes } from './probes.mjs';
import { evaluateDrift, fetchExitIpInfo, fetchFastExitTrace } from './exitMonitor.mjs';
import { generateClashRules } from './clashRules.mjs';
import {
  applyFirewallGuard,
  applyHostsLock,
  applyWindowsTimezone,
  discoverInstalledBrowsers,
  getCommonWindowsTimezones,
  getHostsLockStatus,
  launchManagedBrowser,
  listActiveFirewallRules,
  removeFirewallGuard,
  removeHostsLock,
  restoreFromBackupId,
  restoreWindowsTimezone
} from './protection.mjs';
import { buildHealthReport, buildMarkdownPostmortem, inspectLocalAiClients } from './healthAudit.mjs';
import { sanitizeBufferByName } from './metadataSanitizer.mjs';

const PORT = Number(process.env.ENVGUARD_PORT || 3880);
const HOST = '127.0.0.1';
const DIST_DIR = path.join(ROOT_DIR, 'dist');
const SESSION_TOKEN = crypto.randomBytes(24).toString('hex');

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
let lastProbes = null;
let lastClients = null;
let lastSystemEnv = null;
let lastFirewallRules = [];
let lastRealBrowserAudit = null;
let monitorTimer = null;
let tunWatchdogTimer = null;
let lastFastTunUp = null;
let heartbeatInFlight = false;

function isAllowedOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return u.hostname === '127.0.0.1' || u.hostname === 'localhost';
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
  const exitInfo = await fetchExitIpInfo(proxyForExit);

  const prevTunReady = lastProbes?.tun?.tunReady;
  if (prevTunReady === true && tun.tunReady === false) {
    recordWindowEvent(state, 'tunDropEvents');
    appendEvent(state, 'risk', 'network', '检测到 TUN 虚拟网卡掉线', '虚拟网卡默认路由已失效，请检查代理客户端');
  }

  const drift = evaluateDrift(exitInfo, state.settings.anchor);
  if (drift.drifted) {
    recordWindowEvent(state, 'driftEvents');
    appendEvent(state, 'risk', 'drift', '触发出口漂移告警', drift.reason);
    if (state.settings.driftHardCut) {
      const lockRes = await applyHostsLock(state.settings.platforms, state, { skipIfAlreadyLocked: true });
      if (!lockRes.alreadyLocked) {
        appendEvent(
          state,
          lockRes.ok ? 'warn' : 'risk',
          'drift',
          lockRes.ok ? '漂移硬熔断已自动合闸（含防火墙秒断旧连接）' : '漂移硬熔断合闸失败（需管理员权限）',
          lockRes.ok
            ? `已锁定目标 AI 域名 hosts${lockRes.killSwitchApplied ? ' 并同步通过防火墙掐断已有长连接' : ''}`
            : lockRes.error
        );
      }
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
  return { exitInfo, drift, tun, proxy };
}

async function runFullScan(platformsOverride) {
  const platforms = Array.isArray(platformsOverride) && platformsOverride.length > 0 ? platformsOverride : state.settings.platforms;
  const { exitInfo, drift } = await runExitCheckAndEvaluate('full-scan');
  const [systemEnv, activeProbes, localClients, firewallRules] = await Promise.all([
    getSystemEnvironment(),
    runActiveNegativeProbes(platforms, exitInfo.ok ? exitInfo.ip : ''),
    inspectLocalAiClients(),
    listActiveFirewallRules()
  ]);

  lastSystemEnv = systemEnv;
  lastProbes = activeProbes;
  lastClients = localClients;
  lastFirewallRules = firewallRules;
  const hostsLock = getHostsLockStatus();

  return {
    scannedAt: new Date().toISOString(),
    systemEnv,
    exitInfo,
    drift,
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
    const trace = await fetchFastExitTrace(proxyForTrace);
    if (!trace.ok || !trace.ip) return;

    const prevIp = state.lastExit?.ok ? state.lastExit.ip : '';
    const ipChanged = !prevIp || trace.ip !== prevIp;

    if (ipChanged) {
      await runExitCheckAndEvaluate('fast-heartbeat-change');
      return;
    }

    // Even if IP didn't change since last check, still enforce anchor if currently drifted
    const drift = evaluateDrift(state.lastExit, state.settings.anchor);
    if (drift.drifted && state.settings.driftHardCut && !getHostsLockStatus().locked) {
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
      const lockRes = await applyHostsLock(state.settings.platforms, state, { skipIfAlreadyLocked: true });
      if (!lockRes.alreadyLocked) {
        appendEvent(
          state,
          lockRes.ok ? 'warn' : 'risk',
          'drift',
          lockRes.ok ? 'TUN 掉线 2 秒内自动合闸硬熔断' : 'TUN 掉线自动合闸失败（需管理员权限）',
          lockRes.ok ? '已锁定 AI 域名 hosts 并通过防火墙掐断旧连接' : lockRes.error
        );
      }
    }
    saveState(state);
  } else if (lastFastTunUp === false && fast.up === true) {
    lastFastTunUp = true;
    appendEvent(state, 'ok', 'network', `TUN 虚拟网卡已恢复 (${fast.name})`, `本地地址 ${fast.ipv4}`);
    saveState(state);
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

  // Always run zero-traffic 2-second local TUN watchdog
  lastFastTunUp = hasActiveTunInterfaceFast().up;
  tunWatchdogTimer = setInterval(() => {
    runTunWatchdogTick().catch(() => {});
  }, 2000);
  tunWatchdogTimer.unref();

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
  if (!isAllowedOrigin(req)) {
    sendJson(res, 403, { error: '禁止非本机回环来源访问' });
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
      const systemEnv = lastSystemEnv || (await getSystemEnvironment());
      lastSystemEnv = systemEnv;
      state.driftEvents = pruneWindowEvents(state.driftEvents, 24);
      state.tunDropEvents = pruneWindowEvents(state.tunDropEvents, 24);
      state.driftCount = state.driftEvents.length;
      state.tunDropCount = state.tunDropEvents.length;
      sendJson(res, 200, {
        ok: true,
        token: SESSION_TOKEN,
        version: '1.9.1',
        pid: process.pid,
        systemEnv,
        state,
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
      if (typeof body.keepLockOnExit === 'boolean') state.settings.keepLockOnExit = body.keepLockOnExit;
      if (typeof body.driftHardCut === 'boolean') state.settings.driftHardCut = body.driftHardCut;
      if (typeof body.firewallQuic === 'boolean') state.settings.firewallQuic = body.firewallQuic;
      if (typeof body.firewallIpv6 === 'boolean') state.settings.firewallIpv6 = body.firewallIpv6;
      if (typeof body.firewallUdpLeak === 'boolean') state.settings.firewallUdpLeak = body.firewallUdpLeak;
      if (typeof body.firewallPhysicalAntiDirect === 'boolean') state.settings.firewallPhysicalAntiDirect = body.firewallPhysicalAntiDirect;
      if (typeof body.proxyGroupName === 'string') state.settings.proxyGroupName = body.proxyGroupName.slice(0, 60);
      if (typeof body.maskSensitiveInReport === 'boolean') state.settings.maskSensitiveInReport = body.maskSensitiveInReport;
      saveState(state);
      resetMonitorTimer();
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
      const firewallRules = await listActiveFirewallRules();
      lastFirewallRules = firewallRules;
      sendJson(res, 200, { ...result, hostsLock: getHostsLockStatus(), firewallRules, state, backups: listBackups() });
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
              platforms: state.settings.platforms
            },
            state
          )
        : await removeFirewallGuard(state);
      const activeRules = await listActiveFirewallRules();
      sendJson(res, 200, { ...result, activeRules, state });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/protection/timezone') {
      const body = await readJsonBody(req);
      const result = body.restore ? await restoreWindowsTimezone(state) : await applyWindowsTimezone(body.timezoneId, state);
      lastSystemEnv = await getSystemEnvironment();
      sendJson(res, 200, { ...result, systemEnv: lastSystemEnv, state, backups: listBackups() });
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
      const details = [];
      if (enable) {
        if (getHostsLockStatus().locked) {
          const unlock = await removeHostsLock(state);
          details.push(unlock.ok ? '已解除防误连锁定以放行受保护会话' : `解除锁定失败: ${unlock.error}`);
        }
        const fw = await applyFirewallGuard(
          {
            quic: state.settings.firewallQuic,
            ipv6: state.settings.firewallIpv6,
            udpLeak: state.settings.firewallUdpLeak,
            physicalAntiDirect: state.settings.firewallPhysicalAntiDirect,
            platforms: state.settings.platforms
          },
          state
        );
        details.push(fw.ok ? `防火墙规则已启用 (${fw.applied.length}条)` : `防火墙需管理员权限（已生成预览）`);
        state.protection.active = true;
        state.protection.activatedAt = new Date().toISOString();
        appendEvent(state, 'ok', 'protection', '已启动环境防护会话', details.join('；'));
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
        appendEvent(state, 'info', 'protection', '已关闭环境防护并执行回滚', details.join('；') || '防火墙与临时配置已清理');
      }
      saveState(state);
      sendJson(res, 200, {
        ok: true,
        active: state.protection.active,
        details,
        hostsLock: getHostsLockStatus(),
        firewallRules: await listActiveFirewallRules(),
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

async function activateSessionGuardOnStartup() {
  if (!state.settings.autoSessionGuard) return;
  const sys = await getSystemEnvironment();
  lastSystemEnv = sys;
  if (!sys.isAdmin) {
    appendEvent(state, 'info', 'protection', '运行期自动防漏流待管理员授权', '以管理员身份运行本软件后，将自动在运行期间阻断 QUIC 与 STUN UDP，退出时自动清除');
    return;
  }
  const fw = await applyFirewallGuard(
    {
      quic: state.settings.firewallQuic,
      ipv6: state.settings.firewallIpv6,
      udpLeak: state.settings.firewallUdpLeak,
      physicalAntiDirect: state.settings.firewallPhysicalAntiDirect,
      platforms: state.settings.platforms
    },
    state
  );
  if (fw.ok && fw.applied.length > 0) {
    state.protection.active = true;
    state.protection.activatedAt = new Date().toISOString();
    lastFirewallRules = await listActiveFirewallRules();
    saveState(state);
    appendEvent(state, 'ok', 'protection', '运行期自动防漏流已激活', `已自动启用 ${fw.applied.length} 条防火墙阻断（${fw.applied.map((a) => a.label).join('；')}），退出软件时将自动清除`);
  }
}

async function cleanupSessionGuardOnExit() {
  await removeFirewallGuard(state, true).catch(() => {});
  state.protection.active = false;
  state.protection.activatedAt = null;
  saveState(state);
}

export async function startEnvGuardServer({ port = PORT, openBrowser = false } = {}) {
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
      const url = `http://${HOST}:${actualPort}`;
      console.log(`[ExitGuard] 本机助手已启动: ${url}`);
      await activateSessionGuardOnStartup().catch(() => {});
      resetMonitorTimer();
      if (openBrowser) openBrowserUrl(url);
      resolve({
        url,
        port: actualPort,
        server,
        stop: async () => {
          if (monitorTimer) clearInterval(monitorTimer);
          if (tunWatchdogTimer) clearInterval(tunWatchdogTimer);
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
    cleanupSessionGuardOnExit().finally(() => process.exit(0));
  };
  process.on('SIGINT', handleShutdown);
  process.on('SIGTERM', handleShutdown);
}
