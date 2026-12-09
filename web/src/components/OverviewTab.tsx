import React, { useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Globe,
  Network,
  Radar,
  ShieldAlert
} from 'lucide-react';
import type {
  ActiveProbes,
  BrowserAuditResult,
  CrashRecoveryNotice,
  ExitInfo,
  GuardRuntimeStatus,
  PersistedState,
  RealBrowserAuditSnapshot,
  SystemEnv
} from '../types';

interface Props {
  browserAudit: BrowserAuditResult | null;
  realBrowserAudit: RealBrowserAuditSnapshot | null;
  activeProbes: ActiveProbes | null;
  exitInfo: ExitInfo | null;
  systemEnv: SystemEnv | null;
  state: PersistedState | null;
  guardStatus: GuardRuntimeStatus | null;
  crashRecoveryNotice: CrashRecoveryNotice | null;
  hostsLocked: boolean;
  hideIp: boolean;
  onJumpTab: (tab: string) => void;
  onLaunchBrowser: () => void;
  onRunScan: () => void;
  onEmergencyRestore: () => Promise<void>;
  onEnableFirewallProfiles: () => Promise<void>;
  onResetCounters: () => Promise<void>;
  scanning: boolean;
}

function countInHours(timestamps: string[] | undefined, hours: number) {
  if (!Array.isArray(timestamps) || timestamps.length === 0) return 0;
  const cutoff = Date.now() - hours * 3600 * 1000;
  return timestamps.filter((ts) => {
    const t = Date.parse(ts);
    return Number.isFinite(t) && t >= cutoff;
  }).length;
}

function fmtIp(ip: string, hide: boolean) {
  if (!ip) return '--';
  if (!hide) return ip;
  const p = ip.split('.');
  return p.length === 4 ? `${p[0]}.${p[1]}.*.*` : `${ip.slice(0, 6)}***`;
}

function StatusBadge({ status, label }: { status: string; label?: string }) {
  const map: Record<string, { cls: string; text: string }> = {
    ok: { cls: 'pill-ok', text: label || '通过' },
    warn: { cls: 'pill-warn', text: label || '警告' },
    risk: { cls: 'pill-risk', text: label || '高风险' },
    info: { cls: 'pill-info', text: label || '信息' },
    untested: { cls: 'pill-untested', text: label || '未检测' }
  };
  const cfg = map[status] || map.info;
  return <span className={`pill ${cfg.cls}`}>{cfg.text}</span>;
}

export const OverviewTab: React.FC<Props> = ({
  browserAudit,
  realBrowserAudit,
  activeProbes,
  exitInfo,
  systemEnv,
  state,
  guardStatus,
  crashRecoveryNotice,
  hostsLocked,
  hideIp,
  onJumpTab,
  onLaunchBrowser,
  onRunScan,
  onEmergencyRestore,
  onEnableFirewallProfiles,
  onResetCounters,
  scanning
}) => {
  const [counterWindowHours, setCounterWindowHours] = useState<6 | 24>(6);
  const [resettingCounters, setResettingCounters] = useState(false);
  const isElectronHost = Boolean(browserAudit?.isElectronHost);
  const openInBrowser = (window as Window & { envguardDesktop?: { openInBrowser?: () => Promise<void> } }).envguardDesktop?.openInBrowser;

  const driftInWindow = countInHours(state?.driftEvents, counterWindowHours);
  const dropInWindow = countInHours(state?.tunDropEvents, counterWindowHours);

  // In desktop mode, use synced external real-browser results (never Electron's own built-in shell!)
  const activeBrowserView = isElectronHost ? realBrowserAudit : browserAudit;
  const riskCount = activeBrowserView?.riskCount ?? 0;
  const warnCount = activeBrowserView?.warnCount ?? 0;
  const okCount = activeBrowserView?.okCount ?? 0;

  // System & Terminal checks summary
  const systemAlerts: Array<{ id: string; status: string; title: string; detail: string; targetTab: string }> = [];
  if (activeProbes) {
    if (!activeProbes.tun.tunReady && !activeProbes.proxy.effectiveProxyUrl) {
      systemAlerts.push({ id: 'tun', status: 'risk', title: '未检测到 TUN 或系统代理', detail: '终端与系统流量可能直连', targetTab: 'exit' });
    }
    if (activeProbes.ipv6.status === 'risk') {
      systemAlerts.push({ id: 'ipv6', status: 'risk', title: '公网 IPv6 直连暴露', detail: activeProbes.ipv6.summary, targetTab: 'protection' });
    }
    if (activeProbes.udp53.status === 'risk' || activeProbes.udp53.status === 'warn') {
      systemAlerts.push({ id: 'udp53', status: activeProbes.udp53.status, title: 'DNS 漏流与出口探测 (UDP/53)', detail: activeProbes.udp53.summary, targetTab: 'checks' });
    }
    if (activeProbes.stun.status === 'risk' || activeProbes.stun.status === 'warn') {
      systemAlerts.push({ id: 'stun', status: activeProbes.stun.status, title: 'STUN UDP 反射探测', detail: activeProbes.stun.summary, targetTab: 'checks' });
    }
    if (activeProbes.terminal && (activeProbes.terminal.proxyEnvStatus === 'risk' || activeProbes.terminal.proxyEnvStatus === 'warn')) {
      systemAlerts.push({ id: 'term-proxy', status: activeProbes.terminal.proxyEnvStatus, title: '终端代理环境变量', detail: activeProbes.terminal.proxyEnvSummary, targetTab: 'checks' });
    }
    if (activeProbes.terminal && (activeProbes.terminal.tlsEnvStatus === 'risk' || activeProbes.terminal.tlsEnvStatus === 'warn')) {
      systemAlerts.push({ id: 'term-tls', status: activeProbes.terminal.tlsEnvStatus, title: '终端 TLS / 环境变量', detail: activeProbes.terminal.tlsEnvSummary, targetTab: 'checks' });
    }
  }
  if (exitInfo?.ok && exitInfo.timezone && systemEnv?.ianaTimezone && exitInfo.timezone !== systemEnv.ianaTimezone) {
    systemAlerts.push({
      id: 'tz',
      status: 'warn',
      title: '系统时区与出口不一致',
      detail: `本机 ${systemEnv.ianaTimezone} ≠ 出口 ${exitInfo.timezone}`,
      targetTab: 'system'
    });
  }
  if (activeBrowserView) {
    for (const sig of activeBrowserView.signals) {
      if (sig.status === 'risk' || sig.status === 'warn') {
        systemAlerts.push({
          id: `browser-${sig.id}`,
          status: sig.status,
          title: `浏览器：${sig.label}`,
          detail: sig.reason,
          targetTab: sig.actionHint === 'timezone' ? 'system' : sig.actionHint === 'browser' ? 'protection' : 'checks'
        });
      }
    }
  }

  const termChecks = activeProbes
    ? [
        activeProbes.tun.tunReady || activeProbes.proxy.effectiveProxyUrl ? 'ok' : 'risk',
        activeProbes.ipv6.status,
        activeProbes.udp53.status,
        activeProbes.stun.status,
        activeProbes.terminal?.proxyEnvStatus || 'ok',
        activeProbes.terminal?.tlsEnvStatus || 'ok'
      ]
    : [];
  const termRiskCount = termChecks.filter((s) => s === 'risk').length;
  const termWarnCount = termChecks.filter((s) => s === 'warn').length;
  const termOkCount = termChecks.filter((s) => s === 'ok').length;
  const termUntestedCount = termChecks.filter((s) => s === 'untested').length;

  const firstCardStatus = isElectronHost
    ? !activeProbes
      ? 'untested'
      : termRiskCount > 0
        ? 'risk'
        : termWarnCount > 0
          ? 'warn'
          : termUntestedCount > 0
            ? 'untested'
            : 'ok'
    : !activeBrowserView
      ? 'untested'
      : riskCount > 0
        ? 'risk'
        : warnCount > 0
          ? 'warn'
          : 'ok';
  const firstCardColor =
    firstCardStatus === 'risk'
      ? 'var(--accent-crimson)'
      : firstCardStatus === 'warn' || firstCardStatus === 'untested'
        ? 'var(--accent-amber)'
        : 'var(--accent-emerald)';

  const negativeStatuses = activeProbes ? [activeProbes.ipv6.status, activeProbes.udp53.status, activeProbes.stun.status] : [];
  const negativeAlertCount = negativeStatuses.filter((s) => s === 'risk' || s === 'warn').length;
  const negativeUntestedCount = negativeStatuses.filter((s) => s === 'untested').length;

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">{isElectronHost ? '电脑与终端全局环境总控台' : '浏览器与本机环境总控台'}</h1>
          <p className="section-desc">
            {isElectronHost
              ? '专注检测本机系统、终端 CLI 与全局网络代理环境；不编造假分数，不混入 Electron 内置窗口噪音。'
              : '实时验证当前真实浏览器与本机全局网络环境，检测结果自动同步回桌面端复盘报告。'}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          {isElectronHost && openInBrowser && (
            <button className="btn" onClick={() => openInBrowser()}>
              <Globe size={15} /> 在日常浏览器复检
            </button>
          )}
          <button className="btn btn-primary" onClick={onLaunchBrowser}>
            <Globe size={15} /> 启动受管隔离浏览器
          </button>
          <button className="btn" onClick={onRunScan} disabled={scanning}>
            <Radar size={15} /> {scanning ? '全量探测中…' : '重新全量检测'}
          </button>
        </div>
      </div>

      {isElectronHost && realBrowserAudit && (
        <div className="notice-bar" style={{ borderColor: 'rgba(16, 185, 129, 0.35)', background: 'rgba(16, 185, 129, 0.08)' }}>
          <div>
            <strong>已同步外部真实浏览器检测：</strong>
            {realBrowserAudit.okCount} 通过 · {realBrowserAudit.warnCount} 警告 · {realBrowserAudit.riskCount} 风险（采样于 {new Date(realBrowserAudit.sampledAt).toLocaleTimeString()}），导出报告将自动采用此真实结果。
          </div>
        </div>
      )}

      {systemEnv?.firewallProfiles?.anyDisabled && (
        <div className="notice-bar risk">
          <div>
            <strong>Windows 防火墙未完全开启：</strong>
            {systemEnv.firewallProfiles.summary}
          </div>
          <button className="btn btn-sm btn-danger" onClick={onEnableFirewallProfiles}>
            一键开启系统防火墙
          </button>
        </div>
      )}

      {crashRecoveryNotice && (
        <div className={`notice-bar ${crashRecoveryNotice.ok ? '' : 'warn'}`}>
          <div>
            <strong>WAL 启动自愈提示：</strong>
            检测到上次进程异常退出（残留项：{crashRecoveryNotice.pendingKinds.join(', ') || '无'}），{crashRecoveryNotice.actions.join('；')}。
          </div>
        </div>
      )}

      {guardStatus && (guardStatus.phase === 'debouncing' || guardStatus.phase === 'recovering') && (
        <div className="notice-bar warn">
          <div>
            <strong>{guardStatus.phase === 'debouncing' ? '出口异常防抖观察中：' : '出口回归合规确认中：'}</strong>
            {guardStatus.lastReason || '正在执行二次确认，避免短暂网络抖动误熔断。'}
          </div>
        </div>
      )}

      {hostsLocked && (
        <div className="notice-bar warn">
          <div>
            <strong>防误连硬熔断已合闸：</strong>当前已阻断目标 AI 站点的出站与受管桌面应用直连，切回合规节点后可等待自动解锁或立即手动恢复。
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-sm btn-primary" onClick={onEmergencyRestore}>
              一键解除 & 恢复网络
            </button>
            <button className="btn btn-sm btn-amber" onClick={() => onJumpTab('protection')}>
              管理锁定
            </button>
          </div>
        </div>
      )}

      {exitInfo?.restricted && (
        <div className="notice-bar risk">
          <div>
            <strong>出口受限警告：</strong>当前公网出口位于 <span className="mono">{exitInfo.countryCode || '受限地区'}</span>（{fmtIp(exitInfo.ip, hideIp)}），切勿在此网络下登录或高频请求 Claude / OpenAI / Gemini。
          </div>
          <button className="btn btn-sm btn-danger" onClick={() => onJumpTab('exit')}>
            检查出口与规则
          </button>
        </div>
      )}

      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">
            <span>{isElectronHost ? '电脑与终端环境状态' : '当前浏览器环境检测'}</span>
            <StatusBadge
              status={firstCardStatus}
              label={
                isElectronHost
                  ? !activeProbes
                    ? '探测中'
                    : termRiskCount > 0
                      ? `${termRiskCount} 项高风险`
                      : termWarnCount > 0
                        ? `${termWarnCount} 项关注`
                        : termUntestedCount > 0
                          ? `${termUntestedCount} 项未完成`
                          : '全部通过'
                  : !activeBrowserView
                    ? '未检测'
                    : riskCount > 0
                      ? `${riskCount} 项高风险`
                      : warnCount > 0
                        ? `${warnCount} 项提示`
                        : '全部通过'
              }
            />
          </div>
          <div className="kpi-value" style={{ color: firstCardColor, fontSize: 19 }}>
            {isElectronHost
              ? activeProbes
                ? `${termOkCount} 通过 · ${termWarnCount} 警告 · ${termRiskCount} 风险`
                : '--'
              : activeBrowserView
                ? `${okCount} 通过 · ${warnCount} 警告 · ${riskCount} 风险`
                : '--'}
          </div>
          <div className="kpi-sub">
            {isElectronHost
              ? activeProbes?.terminal?.proxyEnvSummary || '覆盖 TUN / IPv6 / DNS / STUN / 终端代理与 TLS'
              : activeBrowserView
                ? `共检测 ${activeBrowserView.signals.length} 项真实浏览器信号`
                : '等待首次浏览器采样'}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">
            <span>当前公网出口</span>
            <StatusBadge
              status={exitInfo ? exitInfo.riskLevel : 'untested'}
              label={
                exitInfo?.ok
                  ? exitInfo.restricted
                    ? '受限地区'
                    : exitInfo.splitDetected
                      ? '多视角分裂'
                      : `${exitInfo.countryCode} · 一致`
                  : '未检测'
              }
            />
          </div>
          <div className="kpi-value" style={{ fontSize: 20 }}>
            {exitInfo?.ok ? fmtIp(exitInfo.ip, hideIp) : '未获取出口'}
          </div>
          <div className="kpi-sub">
            {activeProbes ? activeProbes.routeMode : '等待本机路由探测'}
            {exitInfo?.ok ? ` · ${exitInfo.countryCode} ${exitInfo.city || exitInfo.region}` : ''}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">
            <span>主动网络漏流探测</span>
            <StatusBadge
              status={
                !activeProbes
                  ? 'untested'
                  : negativeAlertCount > 0
                    ? activeProbes.ipv6.status === 'risk' || activeProbes.udp53.status === 'risk' || activeProbes.stun.status === 'risk'
                      ? 'risk'
                      : 'warn'
                    : negativeUntestedCount > 0
                      ? 'untested'
                      : 'ok'
              }
              label={
                !activeProbes
                  ? '未执行'
                  : negativeAlertCount > 0
                    ? `${negativeAlertCount} 项需关注`
                    : negativeUntestedCount > 0
                      ? `${negativeUntestedCount} 项未完成`
                      : '全部安全'
              }
            />
          </div>
          <div className="kpi-value" style={{ fontSize: 20 }}>
            {activeProbes ? (activeProbes.tun.tunReady ? 'TUN 就绪' : activeProbes.proxy.effectiveProxyUrl ? '系统代理' : '未检出代理') : '--'}
          </div>
          <div className="kpi-sub">
            {activeProbes
              ? `IPv6:${activeProbes.ipv6.exposed ? '暴露' : '阻断'} · DNS:${
                  activeProbes.udp53.status === 'untested'
                    ? '未响应'
                    : activeProbes.udp53.physicalDirectLeaked
                      ? '直连漏流'
                      : activeProbes.udp53.splitDnsCnEgress
                        ? '分流国内'
                        : '安全'
                } · STUN:${
                  activeProbes.stun.status === 'untested'
                    ? '未完成'
                    : activeProbes.stun.mappedIps.length
                      ? '可反射'
                      : '阻断'
                }`
              : '探测 IPv6 / UDP-53 / 默认与物理网卡 STUN'}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">
            <span>近 {counterWindowHours} 小时漂移 / 掉线</span>
            <StatusBadge
              status={state?.protection.active ? (systemEnv?.isAdmin ? 'ok' : 'warn') : 'info'}
              label={state?.protection.active ? (systemEnv?.isAdmin ? '防护已开启' : '会话守护中 (待管理员)') : '待机模式'}
            />
          </div>
          <div className="kpi-value" style={{ fontSize: 22 }}>
            漂移 {driftInWindow} · 掉线 {dropInWindow}
          </div>
          <div className="kpi-sub" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
              时区: <span className="mono">{systemEnv?.windowsTimezone || systemEnv?.ianaTimezone || '--'}</span>
            </span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, flexShrink: 0 }}>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                style={{
                  padding: '1px 6px',
                  fontSize: 11,
                  borderColor: counterWindowHours === 6 ? 'rgba(56,189,248,0.45)' : undefined,
                  color: counterWindowHours === 6 ? 'var(--accent-cyan)' : undefined
                }}
                onClick={() => setCounterWindowHours(6)}
              >
                6h
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                style={{
                  padding: '1px 6px',
                  fontSize: 11,
                  borderColor: counterWindowHours === 24 ? 'rgba(56,189,248,0.45)' : undefined,
                  color: counterWindowHours === 24 ? 'var(--accent-cyan)' : undefined
                }}
                onClick={() => setCounterWindowHours(24)}
              >
                24h
              </button>
              {(driftInWindow > 0 || dropInWindow > 0 || (state?.driftCount ?? 0) > 0 || (state?.tunDropCount ?? 0) > 0) && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  style={{ padding: '1px 6px', fontSize: 11 }}
                  disabled={resettingCounters}
                  onClick={async () => {
                    setResettingCounters(true);
                    try {
                      await onResetCounters();
                    } finally {
                      setResettingCounters(false);
                    }
                  }}
                >
                  清零
                </button>
              )}
            </span>
          </div>
        </div>
      </div>

      {/* Multi-Viewpoint Exit & Real Geo/ASN Info */}
      {exitInfo?.ok && (
        <div style={{ marginBottom: 18 }}>
          {exitInfo.viewpoints && exitInfo.viewpoints.length > 0 && (
            <div className="grid-4" style={{ marginBottom: 14 }}>
              {exitInfo.viewpoints.map((vp) => (
                <div key={vp.id} className="card" style={{ padding: '13px 15px' }}>
                  <div className="kpi-label" style={{ marginBottom: 5 }}>
                    <span>{vp.label}</span>
                    <StatusBadge status={vp.ok ? 'ok' : 'untested'} label={vp.ok ? vp.loc || 'OK' : '未响应'} />
                  </div>
                  <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>
                    {vp.ok ? fmtIp(vp.ip, hideIp) : '--'}
                  </div>
                  <div className="kpi-sub" style={{ marginTop: 4 }}>{vp.detail}</div>
                </div>
              ))}
            </div>
          )}

          <div className="grid-2" style={{ marginBottom: 0 }}>
            <div className="card">
              <div className="kpi-label">
                <span>出口归属与网络信息（实测）</span>
                <span className="mono" style={{ fontSize: 11 }}>{exitInfo.source}</span>
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>地区 / 城市</span>
                <strong>{exitInfo.country} {exitInfo.city ? `· ${exitInfo.city}` : ''}</strong>
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>出口时区</span>
                <strong className="mono">{exitInfo.timezone || '--'}</strong>
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>ASN / 运营商</span>
                <strong className="mono" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {exitInfo.asn ? `${exitInfo.asn} · ` : ''}{exitInfo.org || '--'}
                </strong>
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>网络类型提示</span>
                <span className={`pill ${exitInfo.datacenterHint ? 'pill-info' : 'pill-ok'}`}>
                  {exitInfo.datacenterHint ? '机房 / 骨干网关键字' : '非常见云厂商关键字'}
                </span>
              </div>
            </div>

            <div className="card">
              <div className="kpi-label">
                <span>出口一致性与地区状态</span>
                <StatusBadge
                  status={exitInfo.restricted ? 'risk' : exitInfo.splitDetected ? 'warn' : 'ok'}
                  label={exitInfo.restricted ? '受限地区' : exitInfo.splitDetected ? '存在分流分裂' : '可用且一致'}
                />
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>AI 服务地区支持</span>
                <span className={`pill ${exitInfo.restricted ? 'pill-risk' : 'pill-ok'}`}>
                  {exitInfo.restricted ? `受限 (${exitInfo.countryCode})` : `支持地区 (${exitInfo.countryCode})`}
                </span>
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>多视角分流检查</span>
                <span className={`pill ${exitInfo.splitDetected ? 'pill-warn' : 'pill-ok'}`}>
                  {exitInfo.splitDetected ? '各站点出口 IP 不一致' : 'Cloudflare / Claude / ChatGPT 一致'}
                </span>
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>系统时区匹配</span>
                <span className={`pill ${exitInfo.timezone && systemEnv?.ianaTimezone && exitInfo.timezone !== systemEnv.ianaTimezone ? 'pill-warn' : 'pill-ok'}`}>
                  {exitInfo.timezone && systemEnv?.ianaTimezone
                    ? exitInfo.timezone === systemEnv.ianaTimezone
                      ? `一致 (${systemEnv.ianaTimezone})`
                      : `本机 ${systemEnv.ianaTimezone} ≠ 出口 ${exitInfo.timezone}`
                    : systemEnv?.ianaTimezone || '--'}
                </span>
              </div>
              <div className="sec-row">
                <span style={{ color: 'var(--text-muted)' }}>本地路由模式</span>
                <strong style={{ fontSize: 12.5 }}>{activeProbes?.routeMode || '--'}</strong>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Multi-Platform Endpoint Matrix */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header">
          <h2 className="card-title">
            <Network size={16} color="var(--accent-cyan)" /> 多平台 AI 端点实时连通性矩阵
          </h2>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {activeProbes?.endpoints?.length ? `已探测 ${activeProbes.endpoints.length} 个端点` : '尚未执行探测'}
          </span>
        </div>
        {!activeProbes?.endpoints?.length ? (
          <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>点击右上角「全量检测」测试 Claude / OpenAI / Gemini 连通性与延迟。</div>
        ) : (
          <div className="grid-3" style={{ marginBottom: 0 }}>
            {activeProbes.endpoints.map((ep) => (
              <div key={ep.id} className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 6 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <strong style={{ fontSize: 13 }}>{ep.label}</strong>
                  <StatusBadge status={ep.status} label={ep.reachable ? `${ep.latencyMs}ms` : '不可达'} />
                </div>
                <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                  {ep.host} · {ep.note}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Priority Attention + Recent Activity */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <ShieldAlert size={16} color="var(--accent-amber)" /> 需要优先关注的异常项
            </h2>
            <button className="btn btn-sm btn-ghost" onClick={() => onJumpTab('checks')}>
              查看全部检测 →
            </button>
          </div>
          {systemAlerts.length === 0 ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--accent-emerald)', fontSize: 13 }}>
              <CheckCircle2 size={16} /> 当前电脑终端与网络环境未发现高风险或警告项。
            </div>
          ) : (
            <div className="signal-list">
              {systemAlerts.slice(0, 6).map((item) => (
                <div key={item.id} className="toggle-row">
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <StatusBadge status={item.status} />
                      <strong style={{ fontSize: 13 }}>{item.title}</strong>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>{item.detail}</div>
                  </div>
                  <button
                    className="btn btn-sm"
                    onClick={() => onJumpTab(item.targetTab)}
                  >
                    查看
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Activity size={16} color="var(--accent-emerald)" /> 最近本地遥测与防护日志
            </h2>
            <button className="btn btn-sm btn-ghost" onClick={() => onJumpTab('audit')}>
              导出复盘报告 →
            </button>
          </div>
          {!state?.events?.length ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>暂无事件记录。</div>
          ) : (
            <div className="signal-list" style={{ maxHeight: 280, overflowY: 'auto' }}>
              {[...state.events].reverse().slice(0, 8).map((ev) => (
                <div key={ev.id} className="toggle-row" style={{ alignItems: 'flex-start' }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <StatusBadge status={ev.level} label={ev.category} />
                      <span style={{ fontSize: 13, fontWeight: 600 }}>{ev.title}</span>
                    </div>
                    {ev.detail && <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>{ev.detail}</div>}
                  </div>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', flexShrink: 0 }}>
                    {new Date(ev.at).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
