#!/usr/bin/env node
/**
 * ExitGuard standalone emergency & automation CLI.
 * Usage:
 *   node server/cli.mjs --check [--json]      Read-only compliance check (exit 0=OK, 2=VIOLATED/LOCKED, 1=UNVERIFIED/ERR)
 *   node server/cli.mjs --restore [--keep-tz] Zero-residue idempotent restore of firewall, hosts, DNS, journal, and timezone
 */
import fs from 'node:fs';
import path from 'node:path';
import { ROOT_DIR, loadState } from './state.mjs';
import { detectTunAdapters, detectWindowsFirewallProfiles, detectWindowsProxy } from './probes.mjs';
import { evaluateDrift, fetchExitIpInfo, maskIp } from './exitMonitor.mjs';
import { emergencyRestoreAll, getHostsLockStatus, listActiveFirewallRules } from './protection.mjs';
import { getJournalSummary } from './journal.mjs';

const args = new Set(process.argv.slice(2));
const asJson = args.has('--json');

function getPkgVersion() {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')).version || '2.2.2';
  } catch {
    return '2.2.2';
  }
}

function printHelp() {
  console.log(`ExitGuard CLI (v${getPkgVersion()})
Usage:
  node server/cli.mjs --check [--json]       只读出口合规与防护状态检查 (退出码: 0=通过, 2=异常/已锁定, 1=未验证)
  node server/cli.mjs --restore [--keep-tz]  一键零残留应急恢复 (清理全部防火墙规则、解除 hosts 锁定、刷新 DNS、清理 WAL 账本)
`);
}

async function runCheck() {
  const state = loadState();
  const [proxy, tun, fwProfiles, activeRules] = await Promise.all([
    detectWindowsProxy(),
    detectTunAdapters(),
    detectWindowsFirewallProfiles(),
    listActiveFirewallRules()
  ]);
  const hostsLock = getHostsLockStatus();
  const proxyForExit = tun.tunReady ? '' : proxy.effectiveProxyUrl;
  const allowDirect = tun.tunReady || !state.settings.noDirectFallback;
  const exitInfo = await fetchExitIpInfo(proxyForExit, { allowDirect, skipAiViewpoints: hostsLock.locked });
  const drift = evaluateDrift(exitInfo, state.settings.anchor, {
    failClosedRestricted: state.settings.failClosedRestricted !== false,
    checkViewpoints: !hostsLock.locked
  });
  const journal = getJournalSummary();

  const violated = drift.drifted || hostsLock.locked || fwProfiles.anyDisabled;
  const unverified = !exitInfo.ok;
  const exitCode = violated ? 2 : unverified ? 1 : 0;

  const summary = {
    ok: exitCode === 0,
    exitCode,
    tunReady: tun.tunReady,
    proxyUrl: proxy.effectiveProxyUrl || '',
    exitIpMasked: exitInfo.ok ? maskIp(exitInfo.ip) : '',
    countryCode: exitInfo.countryCode || '',
    restricted: Boolean(exitInfo.restricted),
    drift,
    hostsLocked: hostsLock.locked,
    activeFirewallRules: activeRules.length,
    firewallProfiles: fwProfiles,
    journalPending: journal.pendingCount
  };

  if (asJson) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(`[ExitGuard Check] 状态: ${exitCode === 0 ? 'OK (通过)' : exitCode === 2 ? 'VIOLATED (异常/已锁定)' : 'UNVERIFIED (未验证)'}`);
    console.log(`  路由: ${tun.tunReady ? 'TUN 就绪' : proxy.effectiveProxyUrl ? `代理 (${proxy.effectiveProxyUrl})` : '无 TUN/无代理'}`);
    console.log(`  出口: ${exitInfo.ok ? `${exitInfo.countryCode} · ${maskIp(exitInfo.ip)} (${exitInfo.source})` : `未获取 (${exitInfo.assessment})`}`);
    console.log(`  漂移/受限: ${drift.drifted ? `异常 - ${drift.reason}` : drift.status}`);
    console.log(`  Hosts 锁定: ${hostsLock.locked ? `已锁定 (${hostsLock.lockedDomains.length} 域名)` : '未锁定'}`);
    console.log(`  托管防火墙规则: ${activeRules.length} 条 | 系统防火墙: ${fwProfiles.summary}`);
    console.log(`  WAL 账本待清算项: ${journal.pendingCount}`);
  }
  process.exit(exitCode);
}

async function runRestore() {
  const state = loadState();
  const keepTz = args.has('--keep-tz');
  const res = await emergencyRestoreAll(state, { restoreTimezone: !keepTz, reason: 'cli-restore' });
  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`[ExitGuard Restore] 结果: ${res.ok ? '成功（零残留）' : '部分失败（请确认以管理员身份运行）'}`);
    for (const a of res.actions) console.log(`  [OK] ${a}`);
    for (const e of res.errors) console.error(`  [ERR] ${e}`);
    if (res.actions.length === 0 && res.errors.length === 0) {
      console.log('  当前未发现残留防火墙规则或 hosts 锁定。');
    }
  }
  process.exit(res.ok ? 0 : 1);
}

if (args.has('--restore')) {
  runRestore().catch((err) => {
    console.error('[ExitGuard Restore] 执行出错:', err.message);
    process.exit(1);
  });
} else if (args.has('--check')) {
  runCheck().catch((err) => {
    console.error('[ExitGuard Check] 执行出错:', err.message);
    process.exit(1);
  });
} else {
  printHelp();
  process.exit(0);
}
