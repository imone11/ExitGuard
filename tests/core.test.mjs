import test from 'node:test';
import assert from 'node:assert/strict';
import { generateClashRules } from '../server/clashRules.mjs';
import { detectExitSplit, evaluateDrift, isOfflineCnCandidate, maskIp, suggestWindowsTimezone } from '../server/exitMonitor.mjs';
import { sanitizeJpeg, sanitizePdf, sanitizePng } from '../server/metadataSanitizer.mjs';
import { buildHealthReport, buildMarkdownPostmortem } from '../server/healthAudit.mjs';
import { hasActiveTunInterfaceFast } from '../server/probes.mjs';
import { DEFAULT_SETTINGS, countEventsInHours, pruneWindowEvents } from '../server/state.mjs';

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
