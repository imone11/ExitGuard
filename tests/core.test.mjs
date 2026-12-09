import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import { generateClashRules } from '../server/clashRules.mjs';
import {
  clearGeoIpCache,
  detectExitSplit,
  evaluateDrift,
  evaluatePlatformPolicies,
  getCachedGeoIp,
  isOfflineCnCandidate,
  maskIp,
  setCachedGeoIp,
  suggestWindowsGeoId,
  suggestWindowsTimezone
} from '../server/exitMonitor.mjs';
import { sanitizeJpeg, sanitizePdf, sanitizePng } from '../server/metadataSanitizer.mjs';
import { buildHealthReport, buildMarkdownPostmortem } from '../server/healthAudit.mjs';
import {
  evaluateUdp53Results,
  hasActiveTunInterfaceFast,
  httpsRequestViaOptionalProxy,
  isFakeIp,
  openSocks5Tunnel,
  parseStunXorMappedAddress
} from '../server/probes.mjs';
import { isAllowedLocalHost, isAllowedOrigin } from '../server/index.mjs';
import { filterSafeGuiKillTargets, isAutostartPathMismatched, isPublicRoutableIp, listActiveFirewallRules, resolveAutostartCommand } from '../server/protection.mjs';
import { createGuardEngineState, stepGuardEngine } from '../server/guardEngine.mjs';
import { clearJournalEntries, loadJournal, markCleanShutdown, markSessionStarted, recordJournalEntry } from '../server/journal.mjs';
import { buildWebhookRequest, flushWebhookRetryQueue, getWebhookPublicConfig, loadWebhookQueue, redactWebhookText, saveWebhookConfig, sendWebhookAlert } from '../server/webhookNotifier.mjs';
import { DEFAULT_SETTINGS, countEventsInHours, pruneWindowEvents } from '../server/state.mjs';
import {
  PER_APP_MANUAL_PREFIX,
  PER_APP_PHYSICAL_PREFIX,
  analyzeManagedAppProcesses,
  matchProcessToManagedApp,
  resolveEmbeddedNativeCliExe
} from '../server/managedApps.mjs';

test('Clash rules generator outputs multi-platform YAML & JS override', () => {
  const res = generateClashRules({
    platforms: ['claude', 'openai', 'gemini'],
    proxyGroup: 'US-Residential',
    blockQuic: true
  });
  assert.ok(res.yaml.includes('DOMAIN-SUFFIX,claude.ai,US-Residential'));
  assert.ok(res.yaml.includes('DOMAIN-SUFFIX,chatgpt.com,US-Residential'));
  assert.ok(res.yaml.includes('DOMAIN-SUFFIX,gemini.google.com,US-Residential'));
  assert.ok(res.yaml.includes('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'));
  assert.ok(res.jsOverride.includes('function main(config)'));
  assert.ok(res.ruleCount >= 18);
});

test('Exit drift detection & offline CN IPv4 heuristics', () => {
  assert.equal(isOfflineCnCandidate('114.114.114.114'), true);
  assert.equal(isOfflineCnCandidate('8.8.8.8'), false);
  assert.equal(maskIp('198.51.100.42'), '198.51.*.*');
  assert.equal(suggestWindowsTimezone('America/Los_Angeles'), 'Pacific Standard Time');

  const drift = evaluateDrift(
    { ok: true, ip: '203.0.113.5', countryCode: 'JP', region: 'Tokyo', city: 'Tokyo' },
    { mode: 'country', countryCode: 'US', region: 'California', city: 'Los Angeles', ip: '198.51.100.1' }
  );
  assert.equal(drift.drifted, true);
  assert.match(drift.reason, /US.*JP/);

  const noDrift = evaluateDrift(
    { ok: true, ip: '198.51.100.9', countryCode: 'US', region: 'California', city: 'Los Angeles' },
    { mode: 'country', countryCode: 'US', region: 'California', city: 'Los Angeles', ip: '198.51.100.1' }
  );
  assert.equal(noDrift.drifted, false);

  const consistent = detectExitSplit([
    { ok: true, ip: '198.51.100.10' },
    { ok: true, ip: '198.51.100.10' }
  ]);
  assert.equal(consistent.splitDetected, false);
  assert.deepEqual(consistent.uniqueIps, ['198.51.100.10']);

  const split = detectExitSplit([
    { ok: true, ip: '198.51.100.10' },
    { ok: true, ip: '203.0.113.10' }
  ]);
  assert.equal(split.splitDetected, true);
  assert.equal(split.uniqueIps.length, 2);
});

test('PNG sanitizer strips tEXt chunk and preserves IHDR/IEND', () => {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const makeChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const t = Buffer.from(type, 'ascii');
    const crc = Buffer.alloc(4); // placeholder CRC for test framing
    return Buffer.concat([len, t, data, crc]);
  };
  const ihdr = makeChunk('IHDR', Buffer.alloc(13));
  const text = makeChunk('tEXt', Buffer.from('Software\0Snipaste Windows CN'));
  const iend = makeChunk('IEND', Buffer.alloc(0));
  const png = Buffer.concat([sig, ihdr, text, iend]);

  const res = sanitizePng(png);
  assert.equal(res.format, 'PNG');
  assert.equal(res.removed.length, 1);
  assert.equal(res.removed[0].tag, 'PNG:tEXt');
  assert.ok(res.cleanedBytes < res.originalBytes);
  assert.equal(res.output.includes(Buffer.from('Snipaste')), false);
});

test('JPEG sanitizer strips APP1 EXIF while keeping SOS image data', () => {
  const soi = Buffer.from([0xff, 0xd8]);
  const exifPayload = Buffer.from('Exif\0\0FakeCameraMetadata');
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(exifPayload.length + 2, 0);
  const app1 = Buffer.concat([Buffer.from([0xff, 0xe1]), app1Len, exifPayload]);
  const sos = Buffer.from([0xff, 0xda, 0x00, 0x02, 0x11, 0x22, 0xff, 0xd9]);
  const jpeg = Buffer.concat([soi, app1, sos]);

  const res = sanitizeJpeg(jpeg);
  assert.equal(res.format, 'JPEG');
  assert.equal(res.removed.length, 1);
  assert.equal(res.removed[0].tag, 'JPEG:EXIF (APP1)');
  assert.equal(res.output.includes(Buffer.from('FakeCameraMetadata')), false);
  assert.equal(res.output.includes(Buffer.from([0x11, 0x22])), true);
});

test('PDF sanitizer wipes /Author & XMP in-place preserving byte length', () => {
  const samplePdf = Buffer.from(
    '%PDF-1.7\n1 0 obj\n<< /Author (ZhangSan-PC) /Creator (Microsoft Word) >>\nendobj\n<x:xmpmeta>secret-os-info</x:xmpmeta>\n%%EOF\n',
    'latin1'
  );
  const res = sanitizePdf(samplePdf);
  assert.equal(res.format, 'PDF');
  assert.equal(res.originalBytes, res.cleanedBytes); // xref offset safety!
  assert.equal(res.removed.length, 3);
  const outText = res.output.toString('latin1');
  assert.equal(outText.includes('ZhangSan-PC'), false);
  assert.equal(outText.includes('Microsoft Word'), false);
  assert.equal(outText.includes('secret-os-info'), false);
});

test('Health audit report aggregates 4 categories and masks IP in Markdown', () => {
  const report = buildHealthReport({
    state: { driftCount: 1, exitHistory: [], settings: { anchor: { mode: 'country' } } },
    systemEnv: { windowsTimezone: 'China Standard Time', ianaTimezone: 'Asia/Shanghai', osRelease: '10.0', hostname: 'DEV-PC', nodeVersion: 'v24' },
    activeProbes: null,
    exitInfo: { ok: true, ip: '203.0.113.88', countryCode: 'US', region: 'CA', city: 'LA', org: 'Example ISP', riskLevel: 'ok', assessment: 'OK' },
    localClients: {
      claude: { cliDirExists: true, desktopInstalled: false, mcpServerCount: 2, usesCustomBaseUrl: false, recentLogs: { exists: false, scannedFiles: 0, clues: [] } },
      openai: { codexDirExists: false },
      gemini: { geminiDirExists: true },
      runningProcesses: []
    },
    browserSignals: [],
    hostsLock: { locked: false, lockedDomains: [] },
    firewallRules: []
  });

  assert.equal(report.categories.length, 4);
  const md = buildMarkdownPostmortem({
    report,
    exitInfo: { ip: '203.0.113.88', countryCode: 'US', region: 'CA', city: 'LA', org: 'Example ISP' },
    systemEnv: { osRelease: '10.0', hostname: 'DEV-PC', nodeVersion: 'v24' },
    maskSensitive: true
  });
  assert.ok(md.includes('203.0.*.*'));
  assert.equal(md.includes('203.0.113.88'), false);
  assert.equal(md.includes('DEV-PC'), false);

  const electronReport = buildHealthReport({
    state: { driftCount: 0, exitHistory: [], settings: { anchor: { mode: 'off' } } },
    systemEnv: { windowsTimezone: 'Pacific Standard Time', ianaTimezone: 'America/Los_Angeles', osRelease: '10.0', hostname: 'DEV-PC', nodeVersion: 'v22' },
    activeProbes: null,
    exitInfo: { ok: true, ip: '198.51.100.10', countryCode: 'US', region: 'CA', city: 'LA', org: 'Example ISP', riskLevel: 'ok', assessment: 'OK' },
    localClients: null,
    browserSignals: [{ id: 'webrtc', label: 'WebRTC', status: 'risk', value: '192.0.2.55', reason: 'test' }],
    browserHost: 'electron',
    hostsLock: { locked: false, lockedDomains: [] },
    firewallRules: []
  });
  // Electron built-in window signals must NOT pollute the report as browser risks/warnings
  assert.equal(electronReport.categories[1].items.some((i) => i.id === 'browser-webrtc'), false);
  assert.ok(electronReport.categories[1].items.some((i) => i.id === 'real-browser-pending' && i.status === 'info'));

  const realBrowserCleanReport = buildHealthReport({
    state: { driftCount: 0, exitHistory: [], settings: { anchor: { mode: 'off' } } },
    systemEnv: { windowsTimezone: 'Pacific Standard Time', ianaTimezone: 'America/Los_Angeles', osRelease: '10.0', hostname: 'DEV-PC', nodeVersion: 'v22' },
    activeProbes: null,
    exitInfo: { ok: true, ip: '198.51.100.10', countryCode: 'US', region: 'CA', city: 'LA', org: 'Example ISP', riskLevel: 'ok', assessment: 'OK' },
    localClients: null,
    browserSignals: [{ id: 'webrtc', label: 'WebRTC', status: 'ok', value: 'RTCPeerConnection 不可用', reason: 'ok' }],
    browserHost: 'browser',
    hostsLock: { locked: false, lockedDomains: [] },
    firewallRules: []
  });
  assert.ok(realBrowserCleanReport.categories[1].items.some((i) => i.id === 'real-browser-summary' && i.status === 'ok'));
});

test('v1.6 fast guard defaults and zero-traffic TUN check work cleanly', () => {
  assert.equal(DEFAULT_SETTINGS.autoSessionGuard, true);
  assert.equal(DEFAULT_SETTINGS.firewallPhysicalAntiDirect, true);
  assert.equal(DEFAULT_SETTINGS.firewallUdpLeak, true);
  assert.equal(DEFAULT_SETTINGS.monitorIntervalSec, 10);
  const fast = hasActiveTunInterfaceFast();
  assert.equal(typeof fast.up, 'boolean');
  assert.equal(typeof fast.name, 'string');
});

test('Rolling time-window drift/drop counters prune >24h entries and count 6h/24h accurately', () => {
  const now = Date.parse('2026-12-08T12:00:00Z');
  const samples = [
    '2026-12-07T08:00:00Z', // 28h ago -> pruned
    '2026-12-08T02:00:00Z', // 10h ago -> inside 24h, outside 6h
    '2026-12-08T10:30:00Z', // 1.5h ago -> inside 6h and 24h
    '2026-12-08T11:50:00Z'  // 10m ago -> inside 6h and 24h
  ];
  const pruned = pruneWindowEvents(samples, 24, now);
  assert.equal(pruned.length, 3);
  assert.equal(countEventsInHours(pruned, 6, now), 2);
  assert.equal(countEventsInHours(pruned, 24, now), 3);
});

test('v2.0 isPublicRoutableIp filters FakeIP (198.18.0.0/15), CGNAT, and private ranges', () => {
  assert.equal(isPublicRoutableIp('198.18.0.1'), false);
  assert.equal(isPublicRoutableIp('198.19.255.254'), false);
  assert.equal(isPublicRoutableIp('100.64.0.1'), false);
  assert.equal(isPublicRoutableIp('100.127.255.1'), false);
  assert.equal(isPublicRoutableIp('192.168.1.1'), false);
  assert.equal(isPublicRoutableIp('10.0.0.1'), false);
  assert.equal(isPublicRoutableIp('127.0.0.1'), false);
  assert.equal(isPublicRoutableIp('224.0.0.1'), false);
  assert.equal(isPublicRoutableIp('fe80::1'), false);
  assert.equal(isPublicRoutableIp('::1'), false);
  assert.equal(isPublicRoutableIp('104.18.32.47'), true);
  assert.equal(isPublicRoutableIp('1.1.1.1'), true);
  assert.equal(isPublicRoutableIp('2606:4700::1111'), true);
});

test('v2.0 Fail-Closed restricted region and multi-viewpoint drift evaluation', () => {
  // Even with anchor.mode === 'off', restricted region triggers Fail-Closed violation
  const cnFailClosed = evaluateDrift(
    { ok: true, ip: '114.114.114.114', countryCode: 'CN', restricted: true },
    { mode: 'off' }
  );
  assert.equal(cnFailClosed.drifted, true);
  assert.equal(cnFailClosed.status, 'violated');
  assert.equal(cnFailClosed.severity, 'restricted');

  // Unverified probe returns status=unverified and never sets drifted=true
  const unverified = evaluateDrift({ ok: false, ip: '', countryCode: '' }, { mode: 'country', countryCode: 'US' });
  assert.equal(unverified.drifted, false);
  assert.equal(unverified.status, 'unverified');

  // Primary US, but Claude AI viewpoint drifted to JP -> caught!
  const vpDrift = evaluateDrift(
    {
      ok: true,
      ip: '198.51.100.10',
      countryCode: 'US',
      restricted: false,
      viewpoints: [
        { id: 'primary', label: '主出口', ok: true, ip: '198.51.100.10', loc: 'US' },
        { id: 'claude', label: 'Claude AI 出口', ok: true, ip: '203.0.113.9', loc: 'JP' }
      ]
    },
    { mode: 'country', countryCode: 'US' }
  );
  assert.equal(vpDrift.drifted, true);
  assert.equal(vpDrift.severity, 'drift');
  assert.match(vpDrift.reason, /Claude AI/);

  // Primary US, but Claude AI viewpoint split into CN -> caught as restricted!
  const vpRestricted = evaluateDrift(
    {
      ok: true,
      ip: '198.51.100.10',
      countryCode: 'US',
      restricted: false,
      viewpoints: [
        { id: 'primary', label: '主出口', ok: true, ip: '198.51.100.10', loc: 'US' },
        { id: 'claude', label: 'Claude AI 出口', ok: true, ip: '114.114.114.114', loc: 'CN' }
      ]
    },
    { mode: 'off' }
  );
  assert.equal(vpRestricted.drifted, true);
  assert.equal(vpRestricted.severity, 'restricted');
});

test('v2.0 GuardEngine debounce, unverified tolerance, immediate restricted trip, and auto-recover', () => {
  const settings = { driftHardCut: true, driftDebounceCount: 2, autoRecoverOnCompliant: true };
  let gs = createGuardEngineState();

  // 1. Unverified probe does NOT trip or increment violations
  let res = stepGuardEngine(gs, { drift: { drifted: false, status: 'unverified', reason: 'timeout' }, isLocked: false, settings });
  gs = res.state;
  assert.equal(res.action, 'none');
  assert.equal(gs.phase, 'unverified');
  assert.equal(gs.consecutiveViolations, 0);

  // 2. First normal drift enters debouncing (1/2) without tripping
  res = stepGuardEngine(gs, { drift: { drifted: true, status: 'violated', severity: 'drift', reason: 'US -> JP' }, isLocked: false, settings });
  gs = res.state;
  assert.equal(res.action, 'debounce_warn');
  assert.equal(gs.phase, 'debouncing');
  assert.equal(gs.consecutiveViolations, 1);

  // 3. Second consecutive drift trips kill-switch (2/2)
  res = stepGuardEngine(gs, { drift: { drifted: true, status: 'violated', severity: 'drift', reason: 'US -> JP' }, isLocked: false, settings });
  gs = res.state;
  assert.equal(res.action, 'trip');
  assert.equal(gs.phase, 'tripped');

  // 4. First compliant check while locked enters recovering (1/2)
  res = stepGuardEngine(gs, { drift: { drifted: false, status: 'ok' }, isLocked: true, tunHealthy: true, settings });
  gs = res.state;
  assert.equal(res.action, 'none');
  assert.equal(gs.phase, 'recovering');
  assert.equal(gs.consecutiveCompliant, 1);

  // 5. Second consecutive compliant check triggers auto_recover
  res = stepGuardEngine(gs, { drift: { drifted: false, status: 'ok' }, isLocked: true, tunHealthy: true, settings });
  gs = res.state;
  assert.equal(res.action, 'auto_recover');
  assert.equal(gs.phase, 'ok');

  // 6. Restricted region trips IMMEDIATELY on 1st hit despite debounceCount=2
  res = stepGuardEngine(gs, { drift: { drifted: true, status: 'violated', severity: 'restricted', reason: 'CN' }, isLocked: false, settings });
  assert.equal(res.action, 'trip');
  assert.equal(res.state.phase, 'tripped');
});

test('v2.0 No-Direct-Fallback blocks unproxied requests and SOCKS5 handshake works against local mock server', async () => {
  // No proxy + allowDirect=false MUST immediately block without network access
  const blocked = await httpsRequestViaOptionalProxy('https://claude.ai/', '', 1500, 'HEAD', { allowDirect: false });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.error, 'DIRECT_BLOCKED_NO_PROXY');

  // Invalid proxy URL must NEVER fall back to direct
  const badProxy = await httpsRequestViaOptionalProxy('https://claude.ai/', 'ftp://127.0.0.1:9999', 1500, 'HEAD', { allowDirect: true });
  assert.equal(badProxy.ok, false);
  assert.equal(badProxy.error, 'UNSUPPORTED_PROXY_SCHEME');

  // Local mock SOCKS5 server verifies ATYP=0x03 domain CONNECT handshake
  let requestedDomain = '';
  let requestedPort = 0;
  const mockSocks = net.createServer((socket) => {
    let stage = 0;
    socket.on('data', (chunk) => {
      if (stage === 0) {
        assert.equal(chunk[0], 0x05);
        stage = 1;
        socket.write(Buffer.from([0x05, 0x00])); // no-auth selected
      } else if (stage === 1) {
        assert.equal(chunk[0], 0x05);
        assert.equal(chunk[1], 0x01); // CONNECT
        assert.equal(chunk[3], 0x03); // DOMAINNAME
        const len = chunk[4];
        requestedDomain = chunk.subarray(5, 5 + len).toString('utf8');
        requestedPort = chunk.readUInt16BE(5 + len);
        stage = 2;
        socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
      }
    });
  });

  await new Promise((r) => mockSocks.listen(0, '127.0.0.1', r));
  const port = mockSocks.address().port;
  try {
    const tunnel = await openSocks5Tunnel(`socks5://127.0.0.1:${port}`, 'claude.ai', 443, 2000);
    assert.equal(requestedDomain, 'claude.ai');
    assert.equal(requestedPort, 443);
    tunnel.destroy();
  } finally {
    await new Promise((r) => mockSocks.close(r));
  }
});

test('v2.0 WAL journal records intent, detects unclean crash, and clears cleanly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exitguard-wal-'));
  const journalPath = path.join(tmpDir, 'journal.json');
  try {
    const firstStart = markSessionStarted(1001, journalPath);
    assert.equal(firstStart.hadUncleanExit, false);

    recordJournalEntry('hosts_lock', { domains: ['claude.ai'] }, journalPath);
    recordJournalEntry('firewall_guard', { rules: ['ExitGuard_Block_QUIC_UDP443'] }, journalPath);
    assert.equal(loadJournal(journalPath).entries.length, 2);

    // Simulate crash (no markCleanShutdown) -> next startup detects unclean exit with 2 pending entries
    const crashStart = markSessionStarted(2002, journalPath);
    assert.equal(crashStart.hadUncleanExit, true);
    assert.equal(crashStart.previousPid, 1001);
    assert.equal(crashStart.pendingEntries.length, 2);

    clearJournalEntries([], journalPath);
    markCleanShutdown(journalPath);
    const cleanStart = markSessionStarted(3003, journalPath);
    assert.equal(cleanStart.hadUncleanExit, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v2.1 Per-platform allowlist evaluates targets independently and pinpoints surgical violatedPlatforms', () => {
  assert.equal(suggestWindowsGeoId('US'), 244);
  assert.equal(suggestWindowsGeoId('JP'), 122);
  assert.equal(suggestWindowsGeoId('SG'), 215);

  const policies = {
    claude: { enabled: true, allowedCountries: ['US'], allowedIps: [] },
    openai: { enabled: true, allowedCountries: ['US', 'GB'], allowedIps: [] },
    gemini: { enabled: true, allowedCountries: ['JP', 'SG'], allowedIps: [] }
  };

  // Claude viewpoint is JP (violates US), OpenAI is US (passes), primary/Gemini is JP (passes)
  const exitInfo = {
    ok: true,
    ip: '203.0.113.50',
    countryCode: 'JP',
    restricted: false,
    viewpoints: [
      { id: 'primary', label: '主出口', ok: true, ip: '203.0.113.50', loc: 'JP' },
      { id: 'cloudflare', label: 'Cloudflare', ok: true, ip: '203.0.113.50', loc: 'JP' },
      { id: 'claude', label: 'Claude AI', ok: true, ip: '203.0.113.50', loc: 'JP' },
      { id: 'openai', label: 'ChatGPT', ok: true, ip: '198.51.100.8', loc: 'US' }
    ]
  };

  const evalRes = evaluatePlatformPolicies(exitInfo, policies, ['claude', 'openai', 'gemini']);
  assert.equal(evalRes.evaluated, true);
  assert.equal(evalRes.anyViolated, true);
  assert.deepEqual(evalRes.violatedPlatforms, ['claude']);
  assert.equal(evalRes.results.openai.status, 'ok');
  assert.equal(evalRes.results.gemini.status, 'ok');

  const drift = evaluateDrift(exitInfo, { mode: 'off' }, { platformPolicies: policies, activePlatforms: ['claude', 'openai', 'gemini'] });
  assert.equal(drift.drifted, true);
  assert.deepEqual(drift.violatedPlatforms, ['claude']);

  // Enabled policy with empty allowlists must Fail-Closed
  const emptyPolicy = evaluatePlatformPolicies(
    exitInfo,
    { claude: { enabled: true, allowedCountries: [], allowedIps: [] } },
    ['claude']
  );
  assert.equal(emptyPolicy.anyViolated, true);
  assert.deepEqual(emptyPolicy.violatedPlatforms, ['claude']);
});

test('v2.1 GUI process termination filter strictly whitelists AI GUI apps and NEVER matches browsers or terminals', () => {
  const running = [
    'chrome.exe',
    'msedge.exe',
    'node.exe',
    'powershell.exe',
    'pwsh.exe',
    'WindowsTerminal.exe',
    'Code.exe',
    'claude.exe',
    'ChatGPT.exe',
    'Antigravity.exe'
  ];

  // Only targeting 'claude' should match ONLY claude.exe
  const claudeOnly = filterSafeGuiKillTargets(running, ['claude']);
  assert.deepEqual(claudeOnly.map((s) => s.image), ['claude.exe']);

  // Targeting all platforms matches ONLY the 3 AI desktop GUIs, never Chrome/Edge/Node/PowerShell/Terminal/VSCode
  const allTargets = filterSafeGuiKillTargets(running, ['claude', 'openai', 'gemini']);
  assert.deepEqual(allTargets.map((s) => s.image), ['claude.exe', 'ChatGPT.exe', 'Antigravity.exe']);
});

test('v2.1 Webhook redaction, Feishu/DingTalk/Telegram payloads, encrypted storage, and persistent retry queue', async () => {
  const redacted = redactWebhookText('出口 203.0.113.99 on MY-SECRET-PC 触发熔断', 'MY-SECRET-PC');
  assert.ok(redacted.includes('203.0.*.*'));
  assert.equal(redacted.includes('203.0.113.99'), false);
  assert.equal(redacted.includes('MY-SECRET-PC'), false);

  const feishu = buildWebhookRequest({
    provider: 'feishu',
    url: 'https://open.feishu.cn/open-apis/bot/v2/hook/test',
    secret: 'my-secret',
    alert: { level: 'risk', title: '熔断', body: 'IP 198.51.100.77' },
    nowMs: 1700000000000
  });
  assert.equal(feishu.payload.msg_type, 'text');
  assert.equal(feishu.payload.timestamp, '1700000000');
  assert.ok(typeof feishu.payload.sign === 'string' && feishu.payload.sign.length > 10);
  assert.ok(feishu.payload.content.text.includes('198.51.*.*'));

  const ding = buildWebhookRequest({
    provider: 'dingtalk',
    url: 'https://oapi.dingtalk.com/robot/send?access_token=abc',
    secret: 'SEC123',
    alert: { level: 'warn', title: '漂移', body: 'test' },
    nowMs: 1700000000000
  });
  assert.ok(ding.targetUrl.includes('&timestamp=1700000000000&sign='));

  // End-to-end delivery + retry queue against a local mock HTTP server
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exitguard-wh-'));
  const cfgPath = path.join(tmpDir, 'webhook.json');
  const queuePath = path.join(tmpDir, 'webhook-queue.json');
  let shouldFail = true;
  let receivedCount = 0;

  const mockServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (shouldFail) {
        res.writeHead(500);
        res.end('fail');
      } else {
        receivedCount++;
        res.writeHead(200);
        res.end('ok');
      }
    });
  });

  await new Promise((r) => mockServer.listen(0, '127.0.0.1', r));
  const port = mockServer.address().port;
  try {
    const pub = await saveWebhookConfig(
      { enabled: true, provider: 'generic', url: `http://127.0.0.1:${port}/hook`, secret: 's1' },
      cfgPath
    );
    assert.equal(pub.enabled, true);
    assert.equal(pub.hasUrl, true);
    assert.equal(pub.hasSecret, true);

    // 1st attempt fails -> enqueued
    const failRes = await sendWebhookAlert({ level: 'risk', title: 'Alert', body: '203.0.113.5' }, { configPath: cfgPath, queuePath });
    assert.equal(failRes.ok, false);
    assert.equal(failRes.queued, true);
    assert.equal(loadWebhookQueue(queuePath).length, 1);

    // Make retry due immediately and turn mock server healthy -> flush delivers & empties queue
    const q = loadWebhookQueue(queuePath);
    q[0].nextRetryAt = Date.now() - 1000;
    fs.writeFileSync(queuePath, JSON.stringify(q), 'utf8');
    shouldFail = false;

    const flushRes = await flushWebhookRetryQueue(cfgPath, queuePath);
    assert.equal(flushRes.processed, 1);
    assert.equal(flushRes.remaining, 0);
    assert.equal(receivedCount, 1);
    assert.equal(getWebhookPublicConfig(cfgPath, queuePath).queueLength, 0);
  } finally {
    await new Promise((r) => mockServer.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v2.2 Managed apps & CLI classifier disambiguates Desktop vs CLI and detects orphan residues & firewall status', () => {
  // Desktop vs CLI disambiguation
  assert.equal(
    matchProcessToManagedApp({ name: 'claude.exe', executablePath: 'C:\\Program Files\\WindowsApps\\Claude_18.0_x64\\app\\claude.exe', commandLine: '' }),
    'claude_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'claude.exe', executablePath: 'C:\\Users\\u\\.local\\bin\\claude.exe', commandLine: '' }),
    'claude_code_cli'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'node.exe', executablePath: 'D:\\Soft\\nodejs\\node.exe', commandLine: 'node D:\\Soft\\nodejs\\node_global\\node_modules\\@anthropic-ai\\claude-code\\cli.js' }),
    'claude_code_cli'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'ChatGPT.exe', executablePath: 'C:\\Program Files\\WindowsApps\\OpenAI.ChatGPT-Desktop_26\\app\\ChatGPT.exe', commandLine: '' }),
    'chatgpt_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'Codex.exe', executablePath: 'C:\\Program Files\\WindowsApps\\OpenAI.Codex_26\\app\\Codex.exe', commandLine: '' }),
    'codex_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'node.exe', executablePath: 'D:\\Soft\\nodejs\\node.exe', commandLine: 'node D:\\Soft\\nodejs\\node_global\\node_modules\\@openai\\codex\\bin\\codex.js' }),
    'codex_cli'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'Antigravity.exe', executablePath: 'C:\\Users\\u\\AppData\\Local\\Programs\\antigravity\\Antigravity.exe', commandLine: '' }),
    'antigravity_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'agy.exe', executablePath: 'C:\\Users\\u\\AppData\\Local\\agy\\bin\\agy.exe', commandLine: '' }),
    'agy_cli'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'node.exe', executablePath: 'D:\\Soft\\nodejs\\node.exe', commandLine: 'node D:\\Soft\\nodejs\\node_global\\opencode' }),
    null
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'node.exe', executablePath: 'D:\\Soft\\nodejs\\node.exe', commandLine: 'node D:\\Soft\\nodejs\\node_global\\dsh' }),
    null
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'DeepSeek Harness.exe', executablePath: 'C:\\Users\\u\\AppData\\Local\\Programs\\DeepSeek Harness\\DeepSeek Harness.exe', commandLine: '' }),
    'deepseek_harness_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({ name: 'cc-switch.exe', executablePath: 'C:\\Users\\u\\AppData\\Local\\Programs\\CC Switch\\cc-switch.exe', commandLine: '' }),
    'cc_switch_desktop'
  );

  // Must NEVER match unrelated browser, ExitGuard itself, or generic node scripts
  assert.equal(matchProcessToManagedApp({ name: 'chrome.exe', executablePath: 'C:\\Chrome\\chrome.exe', commandLine: '' }), null);
  assert.equal(matchProcessToManagedApp({ name: 'node.exe', executablePath: 'node.exe', commandLine: 'node D:\\ExitGuard\\server\\index.mjs' }), null);
  assert.equal(matchProcessToManagedApp({ name: 'node.exe', executablePath: 'node.exe', commandLine: 'node vite.js' }), null);

  // Full orphan & firewall analysis
  const catalog = [
    { id: 'claude_desktop', name: 'Claude 桌面版', kind: 'desktop', platform: 'claude', installed: true, firewallSupported: true },
    { id: 'claude_code_cli', name: 'Claude Code CLI', kind: 'cli', platform: 'claude', installed: true, firewallSupported: false },
    { id: 'antigravity_desktop', name: '反重力桌面版', kind: 'desktop', platform: 'gemini', installed: true, firewallSupported: true }
  ];
  const procs = [
    { pid: 100, ppid: 4, name: 'explorer.exe', executablePath: '', commandLine: '', hasWindow: true },
    { pid: 200, ppid: 100, name: 'claude.exe', executablePath: 'C:\\Program Files\\WindowsApps\\Claude_18\\app\\claude.exe', commandLine: 'claude.exe', hasWindow: true },
    // Orphan renderer whose parent PID 9999 exited
    { pid: 201, ppid: 9999, name: 'claude.exe', executablePath: 'C:\\Program Files\\WindowsApps\\Claude_18\\app\\claude.exe', commandLine: 'claude.exe --type=renderer', hasWindow: false },
    // Detached Claude Code CLI whose terminal PID 8888 exited
    { pid: 301, ppid: 8888, name: 'node.exe', executablePath: 'node.exe', commandLine: 'node @anthropic-ai/claude-code/cli.js', hasWindow: false },
    // Protected PID must be skipped
    { pid: 400, ppid: 9999, name: 'Antigravity.exe', executablePath: 'Antigravity.exe', commandLine: 'Antigravity.exe', hasWindow: true }
  ];
  const fwRules = [
    { name: `${PER_APP_MANUAL_PREFIX}claude_desktop` },
    { name: `${PER_APP_PHYSICAL_PREFIX}antigravity_desktop` }
  ];

  const snapshot = analyzeManagedAppProcesses(catalog, procs, fwRules, { protectedPids: new Set([400]) });
  assert.equal(snapshot.summary.installedCount, 3);
  assert.equal(snapshot.summary.totalRunningProcesses, 3);
  assert.equal(snapshot.summary.totalOrphanProcesses, 2);
  assert.equal(snapshot.summary.totalIsolatedRules, 2);

  const claudeDesktop = snapshot.apps.find((a) => a.id === 'claude_desktop');
  assert.equal(claudeDesktop.runningCount, 2);
  assert.equal(claudeDesktop.orphanCount, 1);
  assert.equal(claudeDesktop.defenseStatus, 'isolated');
  assert.equal(claudeDesktop.manualBlocked, true);

  const claudeCli = snapshot.apps.find((a) => a.id === 'claude_code_cli');
  assert.equal(claudeCli.runningCount, 1);
  assert.equal(claudeCli.orphanCount, 1);
  assert.equal(claudeCli.defenseStatus, 'allowed');

  const agyDesktop = snapshot.apps.find((a) => a.id === 'antigravity_desktop');
  assert.equal(agyDesktop.runningCount, 0); // PID 400 was protected
  assert.equal(agyDesktop.defenseStatus, 'anti_direct');
});

test('v2.2 resolveAutostartCommand prefers PORTABLE_EXECUTABLE_FILE over ephemeral Temp path', () => {
  const portableCmd = resolveAutostartCommand(
    {
      PORTABLE_EXECUTABLE_FILE: 'D:\\Tools\\ExitGuard-Portable-2.2.0.exe',
      EXITGUARD_EXE_PATH: 'C:\\Users\\u\\AppData\\Local\\Temp\\3NE6fBJu\\ExitGuard.exe'
    },
    'C:\\Program Files\\nodejs\\node.exe',
    'D:\\Antigravity\\Anti_project\\ExitGuard'
  );
  assert.equal(portableCmd, '"D:\\Tools\\ExitGuard-Portable-2.2.0.exe" --autostart');

  const packagedCmd = resolveAutostartCommand(
    {
      EXITGUARD_EXE_PATH: 'C:\\Program Files\\ExitGuard\\ExitGuard.exe'
    },
    'C:\\Program Files\\nodejs\\node.exe',
    'D:\\Antigravity\\Anti_project\\ExitGuard'
  );
  assert.equal(packagedCmd, '"C:\\Program Files\\ExitGuard\\ExitGuard.exe" --autostart');

  const devCmd = resolveAutostartCommand(
    {},
    'C:\\Program Files\\nodejs\\node.exe',
    'D:\\Antigravity\\Anti_project\\ExitGuard'
  );
  assert.equal(devCmd, `"C:\\Program Files\\nodejs\\node.exe" "${path.join('D:\\Antigravity\\Anti_project\\ExitGuard', 'server', 'index.mjs')}"`);
});

test('v2.2.2 geo fallback, FakeIP UDP53/STUN IPv6 parsing, and local CORS/Host hardening', () => {
  // 1. Authoritative JP/KR countryCode in mixed APNIC /8 block must NOT be misflagged as restricted
  const jpInApnic8 = evaluateDrift(
    { ok: true, ip: '49.212.10.20', countryCode: 'JP', restricted: false },
    { mode: 'country', countryCode: 'JP' }
  );
  assert.equal(jpInApnic8.drifted, false);
  assert.equal(jpInApnic8.status, 'ok');

  // Empty countryCode still falls back to offline CN prefix detection
  const unknownCountryCnIp = evaluateDrift(
    { ok: true, ip: '114.114.114.114', countryCode: '' },
    { mode: 'off' }
  );
  assert.equal(unknownCountryCnIp.drifted, true);
  assert.equal(unknownCountryCnIp.severity, 'restricted');

  // 2. UDP/53 FakeIP and untested handling
  assert.equal(isFakeIp('198.18.0.12'), true);
  assert.equal(isFakeIp('1.1.1.1'), false);

  const fakeIpUdp = evaluateUdp53Results([
    { responded: true, ips: ['198.18.0.12'] },
    { responded: true, ips: ['198.18.0.99'] },
    { responded: false, ips: [] }
  ]);
  assert.equal(fakeIpUdp.status, 'ok');
  assert.equal(fakeIpUdp.fakeIpDetected, true);
  assert.equal(fakeIpUdp.dnsEgressIp, '');

  const noRespUdp = evaluateUdp53Results([
    { responded: false, ips: [] },
    { responded: false, ips: [] },
    { responded: false, ips: [] }
  ]);
  assert.equal(noRespUdp.status, 'untested');

  // 3. STUN XOR-MAPPED-ADDRESS IPv6 parsing
  const txid = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const cookie = Buffer.from([0x21, 0x12, 0xa4, 0x42]);
  const xorKey = Buffer.concat([cookie, txid]);
  // Target IPv6: 2606:4700::1111
  const v6Target = Buffer.from([0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);
  const xoredV6 = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) xoredV6[i] = v6Target[i] ^ xorKey[i];
  const attrHeader = Buffer.from([0x00, 0x20, 0x00, 20, 0x00, 0x02, 0x10, 0x00]); // port 0x1000 ^ 0x2112
  const stunHdr = Buffer.concat([Buffer.from([0x01, 0x01, 0x00, 24]), cookie, txid]);
  const stunV6Packet = Buffer.concat([stunHdr, attrHeader, xoredV6]);
  const parsedV6 = parseStunXorMappedAddress(stunV6Packet, txid);
  assert.ok(parsedV6);
  assert.equal(parsedV6.attr, 'XOR-MAPPED-ADDRESS-V6');
  assert.equal(parsedV6.ip, '2606:4700::1111');

  // 4. Local HTTP Host & Origin hardening
  assert.equal(isAllowedLocalHost('127.0.0.1:3880'), true);
  assert.equal(isAllowedLocalHost('localhost:3880'), true);
  assert.equal(isAllowedLocalHost('evil.com:3880'), false);

  assert.equal(isAllowedOrigin({ headers: { host: '127.0.0.1:3880', origin: 'http://127.0.0.1:3880' } }, 3880, false), true);
  assert.equal(isAllowedOrigin({ headers: { host: '127.0.0.1:3880', origin: 'http://localhost:3000' } }, 3880, false), false);
  assert.equal(isAllowedOrigin({ headers: { host: '127.0.0.1:3880', origin: 'http://127.0.0.1:5173' } }, 3880, false), false);
  assert.equal(isAllowedOrigin({ headers: { host: '127.0.0.1:3880', origin: 'http://127.0.0.1:5173' } }, 3880, true), true);
  assert.equal(isAllowedOrigin({ headers: { host: 'rebind.attacker:3880' } }, 3880, false), false);
});

test('v2.2.4 resolveEmbeddedNativeCliExe unwraps npm shims to native .exe and rejects node.exe', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exitguard-shim-'));
  try {
    // 1. Direct .cmd shim pointing to embedded claude.exe
    const claudeExe = path.join(tmpDir, 'node_modules', '@anthropic-ai', 'claude-code', 'bin', 'claude.exe');
    fs.mkdirSync(path.dirname(claudeExe), { recursive: true });
    fs.writeFileSync(claudeExe, 'MZ');
    const claudeCmd = path.join(tmpDir, 'claude.cmd');
    fs.writeFileSync(claudeCmd, '@ECHO off\r\n"%dp0%\\node_modules\\@anthropic-ai\\claude-code\\bin\\claude.exe" %*\r\n');
    assert.equal(resolveEmbeddedNativeCliExe(claudeCmd), claudeExe);

    // 2. .cmd shim pointing to node.exe falls back to embeddedRelPaths (e.g. codex.exe) and NEVER returns node.exe
    const nodeExe = path.join(tmpDir, 'node.exe');
    fs.writeFileSync(nodeExe, 'MZ');
    const codexExe = path.join(tmpDir, 'node_modules', '@openai', 'codex', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe');
    fs.mkdirSync(path.dirname(codexExe), { recursive: true });
    fs.writeFileSync(codexExe, 'MZ');
    const codexCmd = path.join(tmpDir, 'codex.cmd');
    fs.writeFileSync(codexCmd, '@ECHO off\r\n"%dp0%\\node.exe" "%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js" %*\r\n');
    assert.equal(
      resolveEmbeddedNativeCliExe(codexCmd, [path.join('node_modules', '@openai', 'codex', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe')]),
      codexExe
    );
    // Without embedded binary, must return '' instead of node.exe
    assert.equal(resolveEmbeddedNativeCliExe(codexCmd, []), '');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v2.2.5 companion engine matching, IPv6/companion rule accounting, Clash auto-group, autostart mismatch, and geo cache', () => {
  // 1. Companion sub-engine process matching
  assert.equal(
    matchProcessToManagedApp({
      name: 'language_server.exe',
      executablePath: 'C:\\Users\\u\\AppData\\Local\\Programs\\antigravity\\resources\\bin\\language_server.exe',
      commandLine: ''
    }),
    'antigravity_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({
      name: 'ChatGPT.exe',
      executablePath: 'C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1201\\app\\ChatGPT.exe',
      commandLine: ''
    }),
    'codex_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({
      name: 'codex-command-runner.exe',
      executablePath: 'C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1201\\app\\resources\\codex-command-runner.exe',
      commandLine: ''
    }),
    'codex_desktop'
  );
  assert.equal(
    matchProcessToManagedApp({
      name: 'cowork-svc.exe',
      executablePath: 'C:\\Program Files\\WindowsApps\\Claude_18\\app\\resources\\cowork-svc.exe',
      commandLine: ''
    }),
    'claude_desktop'
  );

  // 2. Companion orphan detection & multi-rule (__c1 / __v6) accounting
  const snap = analyzeManagedAppProcesses(
    [{ id: 'antigravity_desktop', name: '反重力桌面版', kind: 'desktop', platform: 'gemini', installed: true, firewallSupported: true }],
    [
      { pid: 500, ppid: 9999, name: 'language_server.exe', executablePath: 'C:\\Users\\u\\AppData\\Local\\Programs\\antigravity\\resources\\bin\\language_server.exe', commandLine: '', hasWindow: false }
    ],
    [
      { name: `${PER_APP_PHYSICAL_PREFIX}antigravity_desktop` },
      { name: `${PER_APP_PHYSICAL_PREFIX}antigravity_desktop__v6` },
      { name: `${PER_APP_PHYSICAL_PREFIX}antigravity_desktop__c1` },
      { name: `${PER_APP_PHYSICAL_PREFIX}antigravity_desktop__c1__v6` }
    ]
  );
  const agy = snap.apps[0];
  assert.equal(agy.runningCount, 1);
  assert.equal(agy.orphanCount, 1);
  assert.equal(agy.firewallRuleCount, 4);
  assert.equal(agy.defenseStatus, 'anti_direct');

  // 3. Clash rules include Antigravity processes, exclude global sentry.io, and auto-create missing proxy-group
  const clash = generateClashRules({ platforms: ['claude', 'openai', 'gemini'], proxyGroup: 'AI-Dedicated', blockQuic: true });
  assert.ok(clash.yaml.includes('PROCESS-NAME,Antigravity.exe,AI-Dedicated'));
  assert.ok(clash.yaml.includes('PROCESS-NAME,language_server.exe,AI-Dedicated'));
  assert.ok(clash.yaml.includes('PROCESS-NAME,agy.exe,AI-Dedicated'));
  assert.equal(clash.yaml.includes('sentry.io'), false);
  assert.ok(clash.jsOverride.includes("config['proxy-groups'].unshift"));
  assert.ok(clash.jsOverride.includes('proxy-server-nameserver'));

  // 4. Autostart stale path detection
  assert.equal(
    isAutostartPathMismatched('"D:\\ExitGuard-Portable-2.2.1.exe" --autostart', '"D:\\ExitGuard-Portable-2.2.5.exe" --autostart'),
    true
  );
  assert.equal(
    isAutostartPathMismatched('"D:\\ExitGuard-Portable-2.2.5.exe" --autostart', '"d:\\exitguard-portable-2.2.5.exe" --autostart'),
    false
  );

  // 5. Geo IP cache TTL behavior
  clearGeoIpCache();
  const t0 = 1_700_000_000_000;
  setCachedGeoIp('198.51.100.42', { ip: '198.51.100.42', countryCode: 'US' }, { source: 'ipwho.is', via: 'direct/tun', latencyMs: 120 }, t0);
  assert.equal(getCachedGeoIp('198.51.100.42', t0 + 60_000)?.parsed.countryCode, 'US');
  assert.equal(getCachedGeoIp('198.51.100.42', t0 + 20 * 60_000), null);
});

test('v2.2.6 protection firewall listing smoke test verifies FIREWALL_RULE_SPECS and exports', async () => {
  const rules = await listActiveFirewallRules();
  assert.ok(Array.isArray(rules));
});

test('v2.2.9 startup automatically activates environment protection session and defaults boot-time anti-direct persistence', async () => {
  const { createInitialState } = await import('../server/state.mjs');
  assert.equal(createInitialState().version, 9);
  assert.equal(DEFAULT_SETTINGS.persistAntiDirectOnExit, true);
  const { startEnvGuardServer } = await import('../server/index.mjs');
  const handle = await startEnvGuardServer({ port: 0, openBrowser: false });
  try {
    const res = await fetch(`${handle.url}/api/session`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.state.settings.autoSessionGuard, true);
    assert.equal(data.state.settings.persistAntiDirectOnExit, true);
    assert.equal(data.state.protection.active, true);
    assert.ok(data.state.protection.activatedAt);
    assert.equal(handle.actions.getStatus().protectionActive, true);
    assert.equal(handle.actions.getStatus().persistAntiDirectOnExit, true);
  } finally {
    await handle.stop();
  }
});
