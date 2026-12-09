import fs from 'node:fs';
import os from 'node:os';
import { countEventsInHours } from './state.mjs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { maskIp } from './exitMonitor.mjs';

const execFileAsync = promisify(execFile);

function safeReadJson(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function scanRecentLogs(logDir, days = 14) {
  const result = {
    exists: false,
    scannedFiles: 0,
    clues: []
  };
  if (!fs.existsSync(logDir)) return result;
  result.exists = true;

  const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
  const patterns = [
    { key: 'http_403', label: 'HTTP 403 / 权限或地区拒绝', re: /\b403\b|forbidden|region.*not.*supported|unsupported.*country/i },
    { key: 'account_hold', label: '账号受限 / 封控关键词', re: /organization_disabled|account_suspended|hold_notice|banned|disabled_account/i },
    { key: 'cloudflare', label: 'Cloudflare 质询/拦截', re: /cloudflare|cf-ray|just a moment|challenge/i },
    { key: 'rate_limit', label: 'HTTP 429 频控限流', re: /\b429\b|rate_limit|too many requests/i },
    { key: 'network_reset', label: 'TLS/连接中断重置', re: /ECONNRESET|ETIMEDOUT|ECONNREFUSED|ERR_PROXY|ERR_TUNNEL|CERT_/i }
  ];

  const counts = Object.fromEntries(patterns.map((p) => [p.key, 0]));

  try {
    const entries = fs.readdirSync(logDir, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isFile() || !/\.(log|txt)$/i.test(entry.name)) continue;
      const full = path.join(logDir, entry.name);
      const stat = fs.statSync(full);
      if (stat.mtimeMs < cutoff) continue;
      result.scannedFiles++;
      // Read tail at most 128KB per log file
      const size = stat.size;
      const readSize = Math.min(size, 131072);
      const fd = fs.openSync(full, 'r');
      const buf = Buffer.alloc(readSize);
      fs.readSync(fd, buf, 0, readSize, Math.max(0, size - readSize));
      fs.closeSync(fd);
      const text = buf.toString('utf8');
      for (const p of patterns) {
        const matches = text.match(new RegExp(p.re.source, 'gi'));
        if (matches) counts[p.key] += matches.length;
      }
    }
  } catch {
    // ignore unreadable logs
  }

  for (const p of patterns) {
    if (counts[p.key] > 0) {
      result.clues.push({ key: p.key, label: p.label, count: counts[p.key] });
    }
  }
  return result;
}

async function detectRunningAiProcesses() {
  if (process.platform !== 'win32') return [];
  try {
    const { stdout } = await execFileAsync('tasklist.exe', ['/FO', 'CSV', '/NH'], {
      timeout: 3500,
      windowsHide: true,
      maxBuffer: 2 * 1024 * 1024
    });
    const targets = ['claude.exe', 'chatgpt.exe', 'codex.exe', 'gemini.exe', 'clash', 'flclash', 'mihomo', 'v2rayn', 'sing-box', 'xray.exe', 'nekobox'];
    const found = new Map();
    for (const line of stdout.split(/\r?\n/)) {
      const m = line.match(/^"([^"]+)"/);
      if (!m) continue;
      const proc = m[1];
      const lower = proc.toLowerCase();
      if (targets.some((t) => lower.includes(t))) {
        found.set(proc, (found.get(proc) || 0) + 1);
      }
    }
    return [...found.entries()].map(([name, count]) => ({ name, count }));
  } catch {
    return [];
  }
}

function extractUrlHostOnly(raw = '') {
  if (!raw) return '';
  try {
    return new URL(raw).host;
  } catch {
    return '(已配置非标准 URL)';
  }
}

export async function inspectLocalAiClients() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');

  const claudeDir = path.join(home, '.claude');
  const claudeSettings = safeReadJson(path.join(claudeDir, 'settings.json'));
  const claudeDotJson = safeReadJson(path.join(home, '.claude.json'));
  const claudeDesktopDir = path.join(appData, 'Claude');
  const claudeDesktopConfig = safeReadJson(path.join(claudeDesktopDir, 'claude_desktop_config.json'));
  const claudeLogs = scanRecentLogs(path.join(claudeDesktopDir, 'logs'), 14);

  const codexDir = path.join(home, '.codex');
  const geminiDir = path.join(home, '.gemini');
  const runningProcesses = await detectRunningAiProcesses();

  const claudeMcpCount = Object.keys(claudeDesktopConfig?.mcpServers || {}).length + Object.keys(claudeDotJson?.mcpServers || {}).length;
  const anthropicBaseUrl = process.env.ANTHROPIC_BASE_URL || claudeSettings?.env?.ANTHROPIC_BASE_URL || '';
  const openaiBaseUrl = process.env.OPENAI_BASE_URL || '';

  return {
    scannedAt: new Date().toISOString(),
    claude: {
      cliDirExists: fs.existsSync(claudeDir),
      settingsExists: Boolean(claudeSettings),
      desktopInstalled: fs.existsSync(claudeDesktopDir),
      mcpServerCount: claudeMcpCount,
      usesCustomBaseUrl: Boolean(anthropicBaseUrl),
      customBaseHost: extractUrlHostOnly(anthropicBaseUrl),
      hasApiKeyEnv: Boolean(process.env.ANTHROPIC_API_KEY || claudeSettings?.env?.ANTHROPIC_API_KEY),
      recentLogs: claudeLogs
    },
    openai: {
      codexDirExists: fs.existsSync(codexDir),
      usesCustomBaseUrl: Boolean(openaiBaseUrl),
      customBaseHost: extractUrlHostOnly(openaiBaseUrl),
      hasApiKeyEnv: Boolean(process.env.OPENAI_API_KEY)
    },
    gemini: {
      geminiDirExists: fs.existsSync(geminiDir),
      hasApiKeyEnv: Boolean(process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY)
    },
    runningProcesses
  };
}

export function buildHealthReport({ state, systemEnv, activeProbes, exitInfo, localClients, browserSignals = [], browserHost = 'browser', hostsLock, firewallRules = [] }) {
  const categories = {
    network: { id: 'network', title: '网络与防护', color: 'cyan', items: [] },
    runtime: { id: 'runtime', title: '运行环境', color: 'amber', items: [] },
    account: { id: 'account', title: '账号与配置指纹', color: 'violet', items: [] },
    history: { id: 'history', title: '历史溯源', color: 'rose', items: [] }
  };

  // 1. Network & Protection
  if (activeProbes) {
    categories.network.items.push({
      id: 'route-mode',
      title: '代理 / TUN 虚拟网卡路由',
      status: activeProbes.tun.tunReady ? 'ok' : activeProbes.proxy.effectiveProxyUrl ? 'warn' : 'risk',
      summary: activeProbes.tun.tunReady
        ? `虚拟网卡就绪 (${activeProbes.tun.adapters.map((a) => a.name).join(', ')}${activeProbes.tun.tunRouteMode ? ` · ${activeProbes.tun.tunRouteMode}` : ''})`
        : activeProbes.proxy.effectiveProxyUrl
          ? `未检测到就绪 TUN，当前走系统/环境变量代理 (${activeProbes.proxy.effectiveProxyUrl})`
          : '未检测到 TUN 虚拟网卡或系统代理，AI 流量可能直连！',
      evidence: JSON.stringify({ routeMode: activeProbes.routeMode, tun: activeProbes.tun, proxy: activeProbes.proxy.systemProxyServer }, null, 2)
    });

    categories.network.items.push({
      id: 'ipv6-probe',
      title: 'IPv6 直连漏流探测',
      status: activeProbes.ipv6.status,
      summary: activeProbes.ipv6.summary,
      evidence: JSON.stringify(activeProbes.ipv6.results, null, 2)
    });

    categories.network.items.push({
      id: 'udp53-probe',
      title: 'DNS 漏流与出口探测 (UDP/53)',
      status: activeProbes.udp53.status,
      summary: activeProbes.udp53.summary,
      evidence: JSON.stringify(activeProbes.udp53.results, null, 2)
    });

    categories.network.items.push({
      id: 'stun-probe',
      title: 'STUN UDP 反射 IP 探测（默认路由 + 物理网卡）',
      status: activeProbes.stun.status,
      summary: activeProbes.stun.summary,
      evidence: JSON.stringify(activeProbes.stun.results, null, 2)
    });

    categories.network.items.push({
      id: 'firewall-guard',
      title: 'Windows 防火墙状态与托管规则',
      status: systemEnv?.firewallProfiles?.anyDisabled ? 'risk' : firewallRules.length > 0 ? 'ok' : 'info',
      summary: systemEnv?.firewallProfiles?.anyDisabled
        ? systemEnv.firewallProfiles.summary
        : firewallRules.length > 0
          ? `防火墙已开启；生效 ${firewallRules.length} 条托管规则 (${firewallRules.map((r) => r.label).join('、')})`
          : 'Windows 防火墙已启用；当前未部署 ExitGuard 托管规则（可选功能）',
      evidence: JSON.stringify({ firewallProfiles: systemEnv?.firewallProfiles || null, rules: firewallRules }, null, 2)
    });
  }

  if (exitInfo) {
    categories.network.items.push({
      id: 'exit-geo',
      title: '公网出口地区与性质',
      status: exitInfo.riskLevel === 'untested' ? 'warn' : exitInfo.riskLevel,
      summary: exitInfo.assessment,
      evidence: JSON.stringify({ countryCode: exitInfo.countryCode, region: exitInfo.region, city: exitInfo.city, asn: exitInfo.asn, org: exitInfo.org, source: exitInfo.source }, null, 2)
    });
  }

  // 2. Runtime & Terminal Environment
  if (activeProbes?.terminal) {
    categories.runtime.items.push({
      id: 'terminal-proxy-env',
      title: '终端代理环境变量与 Git 代理校验',
      status: activeProbes.terminal.proxyEnvStatus,
      summary: activeProbes.terminal.proxyEnvSummary,
      evidence: JSON.stringify({ proxyEnv: activeProbes.terminal.proxyEnv, gitProxy: activeProbes.terminal.gitProxy, proxyChecks: activeProbes.terminal.proxyChecks }, null, 2)
    });

    categories.runtime.items.push({
      id: 'terminal-tls-env',
      title: '终端 TLS 校验与环境变量检查',
      status: activeProbes.terminal.tlsEnvStatus,
      summary: activeProbes.terminal.tlsEnvSummary,
      evidence: JSON.stringify({ tlsInsecure: activeProbes.terminal.tlsInsecure, customCa: activeProbes.terminal.customCa, envTz: activeProbes.terminal.envTz, envLang: activeProbes.terminal.envLang }, null, 2)
    });
  }

  if (systemEnv) {
    const isCnTz = /China|Shanghai|Chongqing|Hong_Kong|Taipei|Asia\/Shanghai/i.test(`${systemEnv.windowsTimezone} ${systemEnv.ianaTimezone}`);
    const tzMismatch = exitInfo?.ok && exitInfo.timezone && systemEnv.ianaTimezone && exitInfo.timezone !== systemEnv.ianaTimezone;
    categories.runtime.items.push({
      id: 'system-timezone',
      title: '系统时区与出口一致性',
      status: isCnTz ? 'risk' : tzMismatch ? 'warn' : 'ok',
      summary: isCnTz
        ? `当前系统时区为中国相关时区 (${systemEnv.windowsTimezone || systemEnv.ianaTimezone})，与海外出口节点存在显著特征偏差`
        : tzMismatch
          ? `系统时区 (${systemEnv.ianaTimezone}) 与当前出口时区 (${exitInfo.timezone}) 不一致`
          : `系统时区正常 (${systemEnv.windowsTimezone || systemEnv.ianaTimezone})`,
      evidence: JSON.stringify({ windowsTimezone: systemEnv.windowsTimezone, ianaTimezone: systemEnv.ianaTimezone, exitTimezone: exitInfo?.timezone || '' }, null, 2)
    });

    if (systemEnv.systemLocale || systemEnv.homeLocation) {
      categories.runtime.items.push({
        id: 'os-locale-region',
        title: 'Windows 系统区域与显示语言',
        status: 'info',
        summary: `格式区域: ${systemEnv.systemLocale || '--'} · 界面语言: ${systemEnv.uiLocale || '--'}${systemEnv.homeLocation ? ` · 系统国家/地区: ${systemEnv.homeLocation}` : ''}（终端 CLI 一般不读取 Windows 地区设置，仅作整机记录）`,
        evidence: JSON.stringify({ systemLocale: systemEnv.systemLocale, uiLocale: systemEnv.uiLocale, homeLocation: systemEnv.homeLocation }, null, 2)
      });
    }
  }

  // Only include real external browser signals in the report (never pollute with Electron's own built-in shell!)
  if (browserHost === 'browser' && browserSignals.length > 0) {
    const flagged = browserSignals.filter((s) => s.status === 'risk' || s.status === 'warn');
    if (flagged.length === 0) {
      categories.runtime.items.push({
        id: 'real-browser-summary',
        title: '外部真实浏览器环境检测',
        status: 'ok',
        summary: `已在外部真实浏览器完成 ${browserSignals.length} 项检测（时区 / 语言 / WebRTC / UA 等），全部通过`,
        evidence: JSON.stringify(browserSignals, null, 2)
      });
    } else {
      for (const sig of flagged) {
        categories.runtime.items.push({
          id: `browser-${sig.id}`,
          title: `浏览器信号：${sig.label}`,
          status: sig.status,
          summary: `${sig.value} — ${sig.reason}`,
          evidence: JSON.stringify(sig, null, 2)
        });
      }
    }
  } else {
    categories.runtime.items.push({
      id: 'real-browser-pending',
      title: '外部真实浏览器检测',
      status: 'info',
      summary: '本次报告聚焦电脑终端与系统全局环境；如需附带日常 Chrome/Edge 检测结果，请在外部浏览器打开本地面板一次',
      evidence: JSON.stringify({ browserHost, sampledCount: browserSignals.length }, null, 2)
    });
  }

  if (activeProbes?.endpoints?.length) {
    const failedEps = activeProbes.endpoints.filter((e) => e.status !== 'ok');
    categories.runtime.items.push({
      id: 'ai-endpoints',
      title: '多平台 AI 端点连通性',
      status: failedEps.some((e) => e.status === 'risk') ? 'risk' : failedEps.length > 0 ? 'warn' : 'ok',
      summary: failedEps.length === 0
        ? `全部 ${activeProbes.endpoints.length} 个目标端点可达`
        : `${failedEps.length}/${activeProbes.endpoints.length} 个端点存在异常：${failedEps.map((e) => `${e.label}(${e.note})`).join('；')}`,
      evidence: JSON.stringify(activeProbes.endpoints, null, 2)
    });
  }

  // 3. Account & Local Config Fingerprint (Read-Only)
  if (localClients) {
    categories.account.items.push({
      id: 'claude-local-config',
      title: 'Claude / Claude Code 本机配置指纹',
      status: localClients.claude.usesCustomBaseUrl ? 'info' : localClients.claude.cliDirExists || localClients.claude.desktopInstalled ? 'ok' : 'info',
      summary: [
        localClients.claude.cliDirExists ? '检测到 ~/.claude' : '未发现 ~/.claude',
        localClients.claude.desktopInstalled ? '检测到 Claude Desktop' : '未发现 Claude Desktop',
        localClients.claude.usesCustomBaseUrl ? `使用中转端点 (${localClients.claude.customBaseHost})` : '直连官方端点',
        `MCP 服务数: ${localClients.claude.mcpServerCount}`
      ].join(' · '),
      evidence: JSON.stringify(localClients.claude, null, 2)
    });

    const activeCorePattern = /^(sing-box|mihomo|xray|clash|clash-meta|v2ray)\.exe$/i;
    const helperServicePattern = /(service|helper)\.exe$/i;
    const activeCores = localClients.runningProcesses.filter((p) => activeCorePattern.test(p.name));
    const bgServices = localClients.runningProcesses.filter((p) => helperServicePattern.test(p.name));
    const hasV2rayN = localClients.runningProcesses.some((p) => /^v2rayn\.exe$/i.test(p.name));
    const coreNamesLower = new Set(activeCores.map((p) => p.name.toLowerCase()));
    // v2rayN TUN mode legitimately runs xray.exe + sing-box.exe together as one stack
    const isV2rayNTunPair = hasV2rayN && coreNamesLower.size === 2 && coreNamesLower.has('xray.exe') && coreNamesLower.has('sing-box.exe');
    const multiCoreConflict = activeCores.length >= 2 && !isV2rayNTunPair;

    categories.account.items.push({
      id: 'proxy-process-conflict',
      title: '代理内核与后台服务并发检查',
      status: multiCoreConflict ? 'warn' : activeCores.length >= 1 ? 'ok' : 'info',
      summary: multiCoreConflict
        ? `检测到同时运行多个不同代理内核 (${activeCores.map((p) => p.name).join(', ')})，可能导致 TUN 路由或 DNS 劫持冲突`
        : isV2rayNTunPair
          ? `当前为 v2rayN 标准 TUN 协同架构 (xray.exe + sing-box.exe)${bgServices.length > 0 ? `；后台另有 ${bgServices.length} 个常驻服务 (${bgServices.map((p) => p.name).join(', ')})` : ''}`
          : activeCores.length === 1
            ? `当前活动代理内核唯一 (${activeCores[0].name})${bgServices.length > 0 ? `；另有 ${bgServices.length} 个其他客户端后台常驻服务 (${bgServices.map((p) => p.name).join(', ')})` : ''}`
            : `未检出独立代理内核进程（当前相关进程: ${localClients.runningProcesses.map((p) => `${p.name}×${p.count}`).join(', ') || '无'}）`,
      evidence: JSON.stringify({ activeCores, bgServices, isV2rayNTunPair, all: localClients.runningProcesses }, null, 2)
    });

    categories.account.items.push({
      id: 'multi-ai-cli',
      title: 'OpenAI / Codex 与 Gemini 本机环境',
      status: 'info',
      summary: `Codex 目录: ${localClients.openai.codexDirExists ? '存在' : '无'}${localClients.openai.usesCustomBaseUrl ? ` (中转: ${localClients.openai.customBaseHost})` : ''} | Gemini 目录: ${localClients.gemini.geminiDirExists ? '存在' : '无'} | 相关进程: ${localClients.runningProcesses.map((p) => `${p.name}×${p.count}`).join(', ') || '无'}`,
      evidence: JSON.stringify({ openai: localClients.openai, gemini: localClients.gemini, runningProcesses: localClients.runningProcesses }, null, 2)
    });

    categories.account.items.push({
      id: 'hosts-lock-state',
      title: '防误连 hosts 锁定状态',
      status: hostsLock?.locked ? 'warn' : 'ok',
      summary: hostsLock?.locked ? `防误连锁定已合闸（阻断 ${hostsLock.lockedDomains.length} 个域名）` : '防误连锁定当前未合闸（正常放行状态）',
      evidence: JSON.stringify(hostsLock, null, 2)
    });
  }

  // 4. History & Traceability
  const recentDrift = Array.isArray(state.driftEvents)
    ? countEventsInHours(state.driftEvents, 24)
    : state.driftCount || 0;
  categories.history.items.push({
    id: 'exit-drift-history',
    title: '出口 IP 漂移与节点稳定性溯源（近 24 小时）',
    status: recentDrift >= 3 ? 'risk' : recentDrift > 0 ? 'warn' : 'ok',
    summary: `近 24 小时检测到 ${recentDrift} 次出口漂移事件，已记录 ${state.exitHistory.length} 次出口采样（当前锚定模式: ${state.settings.anchor.mode}）`,
    evidence: JSON.stringify(state.exitHistory.slice(-10), null, 2)
  });

  if (localClients?.claude?.recentLogs) {
    const logs = localClients.claude.recentLogs;
    const hasRiskClue = logs.clues.some((c) => c.key === 'account_hold' || c.key === 'http_403');
    categories.history.items.push({
      id: 'client-log-clues',
      title: '近 14 天 Claude 客户端日志异常线索',
      status: hasRiskClue ? 'risk' : logs.clues.length > 0 ? 'warn' : 'ok',
      summary: !logs.exists
        ? '未检测到 Claude Desktop 本地日志目录'
        : logs.clues.length === 0
          ? `已扫描 ${logs.scannedFiles} 个近 14 天日志文件，未发现 403/封控/Cloudflare 关键字`
          : `在 ${logs.scannedFiles} 个日志中发现线索：${logs.clues.map((c) => `${c.label} ×${c.count}`).join('、')}`,
      evidence: JSON.stringify(logs, null, 2)
    });
  }

  const allItems = Object.values(categories).flatMap((c) => c.items);
  const riskCount = allItems.filter((i) => i.status === 'risk').length;
  const warnCount = allItems.filter((i) => i.status === 'warn').length;
  const okCount = allItems.filter((i) => i.status === 'ok').length;

  return {
    generatedAt: new Date().toISOString(),
    summary: { total: allItems.length, riskCount, warnCount, okCount },
    categories: Object.values(categories)
  };
}

export function buildMarkdownPostmortem({ report, exitInfo, systemEnv, browserHost = 'browser', maskSensitive = true }) {
  const ipDisplay = exitInfo?.ip ? (maskSensitive ? maskIp(exitInfo.ip) : exitInfo.ip) : '未获取';
  const hostDisplay = maskSensitive ? '<masked-host>' : systemEnv?.hostname || 'unknown';

  const lines = [
    '# ExitGuard 出口卫士 — 环境健康与网络检测报告',
    '',
    `- 生成时间：\`${report.generatedAt}\``,
    `- 主机环境：Windows \`${systemEnv?.osRelease || ''}\` (${hostDisplay}) · Node \`${systemEnv?.nodeVersion || ''}\``,
    `- 检测范围：电脑系统与终端全局环境${browserHost === 'browser' ? ' + 外部真实浏览器实测' : '（未混入 Electron 内置窗口噪音）'}`,
    `- 当前出口：\`${ipDisplay}\` (${exitInfo?.countryCode || '未知'} / ${exitInfo?.region || ''} ${exitInfo?.city || ''} · ${exitInfo?.org || '未知组织'})`,
    `- 概览统计：高风险 **${report.summary.riskCount}** 项 · 警告 **${report.summary.warnCount}** 项 · 正常 **${report.summary.okCount}** 项`,
    '',
    '> 声明：本报告仅基于本机环境信号、主动网络探测与只读客户端日志线索汇总，不包含任何 Cookie/Token/API Key，也不等同于官方封号概率。',
    ''
  ];

  const badge = (s) => (s === 'risk' ? '[高风险]' : s === 'warn' ? '[警告]' : s === 'ok' ? '[通过]' : '[信息]');

  for (const cat of report.categories) {
    lines.push(`## ${cat.title}`);
    lines.push('');
    for (const item of cat.items) {
      lines.push(`- ${badge(item.status)} **${item.title}**：${item.summary}`);
    }
    lines.push('');
  }

  lines.push('---');
  lines.push('*Generated locally by ExitGuard (zero cloud upload).*');
  return lines.join('\n');
}
