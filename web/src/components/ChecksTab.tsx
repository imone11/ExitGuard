import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Radar, RefreshCw, Search, ShieldCheck, Wrench } from 'lucide-react';
import type { ActiveProbes, BrowserAuditResult, BrowserSignal, RealBrowserAuditSnapshot, SystemEnv } from '../types';

interface Props {
  browserAudit: BrowserAuditResult | null;
  realBrowserAudit: RealBrowserAuditSnapshot | null;
  activeProbes: ActiveProbes | null;
  systemEnv?: SystemEnv | null;
  firewallRules?: Array<{ key?: string; name: string; label: string }>;
  hideIp?: boolean;
  onRescanBrowser: () => void;
  onRunFullScan: () => void;
  onJumpProtection: () => void;
  scanning: boolean;
}

function maskIpsInText(text: string, hide: boolean): string {
  if (!hide || !text) return text;
  return text.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (full, a, b) => {
    if (full === '127.0.0.1' || full === '0.0.0.0' || full === '1.1.1.1' || full === '223.5.5.5') return full;
    return `${a}.${b}.*.*`;
  });
}

const FEASIBILITY_TEXT: Record<BrowserSignal['feasibility'], { label: string; cls: string }> = {
  auto: { label: '本机可自动处理', cls: 'pill-ok' },
  manual: { label: '需手动设置', cls: 'pill-warn' },
  info: { label: '仅环境特征说明', cls: 'pill-info' }
};

export const ChecksTab: React.FC<Props> = ({
  browserAudit,
  realBrowserAudit,
  activeProbes,
  systemEnv,
  firewallRules = [],
  hideIp = false,
  onRescanBrowser,
  onRunFullScan,
  onJumpProtection,
  scanning
}) => {
  const [filter, setFilter] = useState<'all' | 'risk' | 'warn' | 'ok'>('all');
  const [query, setQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const isElectronHost = Boolean(browserAudit?.isElectronHost);
  const desktopBridge = (window as Window & { envguardDesktop?: { openInBrowser?: () => Promise<void>; relaunchAsAdmin?: () => Promise<void> } }).envguardDesktop;
  const openInBrowser = desktopBridge?.openInBrowser;
  const relaunchAsAdmin = desktopBridge?.relaunchAsAdmin;
  const hasStunFirewallRule = firewallRules.some((r) => r.name === 'ExitGuard_Block_STUN_UDP');
  const effectiveBrowserSignals = isElectronHost ? realBrowserAudit?.signals || [] : browserAudit?.signals || [];

  const filteredSignals = useMemo(() => {
    const list = effectiveBrowserSignals;
    return list.filter((s) => {
      if (filter !== 'all' && s.status !== filter) return false;
      if (query.trim()) {
        const q = query.toLowerCase();
        return `${s.label} ${s.value} ${s.reason} ${s.guidance}`.toLowerCase().includes(q);
      }
      return true;
    });
  }, [effectiveBrowserSignals, filter, query]);

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">环境检测与主动负向探测</h1>
          <p className="section-desc">
            左侧/上方为本机绕过代理的真实网络主动探测，下方为浏览器逐项指纹信号与可行性修复说明。
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn" onClick={onRescanBrowser}>
            <RefreshCw size={14} /> 仅复检浏览器
          </button>
          <button className="btn btn-primary" onClick={onRunFullScan} disabled={scanning}>
            <Radar size={14} /> {scanning ? '探测中…' : '执行全量负向探测'}
          </button>
        </div>
      </div>

      {/* Active Negative Probing Grid */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header">
          <h2 className="card-title">
            <Radar size={16} color="var(--accent-cyan)" /> 主动负向探测（Active Negative Probing）
          </h2>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {activeProbes ? `探测时间 ${new Date(activeProbes.probedAt).toLocaleTimeString()}` : '未执行'}
          </span>
        </div>

        {!activeProbes ? (
          <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>点击「执行全量负向探测」由本机 Node.js 助手发起真实 IPv6 / UDP-53 / STUN / 本地端口探测。</div>
        ) : (
          <div className="grid-2" style={{ marginBottom: 0 }}>
            <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>1. 公网 IPv6 直连漏流探测</strong>
                <span className={`pill pill-${activeProbes.ipv6.status}`}>
                  {activeProbes.ipv6.exposed ? '存在暴露' : '已阻断/无路由'}
                </span>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{activeProbes.ipv6.summary}</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                {activeProbes.ipv6.results.map((r) => `${r.label}: ${r.open ? `OPEN (${r.latencyMs}ms)` : r.error}`).join(' | ')}
              </div>
            </div>

            <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>2. DNS 漏流与出口探测 (UDP/53)</strong>
                <span className={`pill pill-${activeProbes.udp53.status}`}>
                  {activeProbes.udp53.physicalDirectLeaked
                    ? '物理直连漏流'
                    : activeProbes.udp53.splitDnsCnEgress
                      ? '分流含国内DNS'
                      : activeProbes.udp53.status === 'untested'
                        ? '未响应/未完成'
                        : '正常'}
                </span>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{maskIpsInText(activeProbes.udp53.summary, hideIp)}</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                {maskIpsInText(activeProbes.udp53.results.map((r) => `${r.label}: ${r.responded ? `${r.detail} (${r.latencyMs}ms)` : r.detail}`).join(' | '), hideIp)}
              </div>
            </div>

            <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>3. STUN UDP 反射探测（默认 + 物理网卡）</strong>
                <span className={`pill pill-${activeProbes.stun.status}`}>
                  {activeProbes.stun.status === 'risk'
                    ? '默认路由泄露'
                    : activeProbes.stun.status === 'warn'
                      ? '物理网卡可绕过'
                      : activeProbes.stun.status === 'untested'
                        ? '未完成/DNS失败'
                        : '已阻断/一致'}
                </span>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{maskIpsInText(activeProbes.stun.summary, hideIp)}</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                {maskIpsInText(activeProbes.stun.results.map((r) => `[${r.scopeLabel || '默认'}] ${r.host}: ${r.detail}`).join(' | '), hideIp)}
              </div>
              {(activeProbes.stun.status === 'warn' || activeProbes.stun.status === 'risk') && systemEnv && !systemEnv.isAdmin && (
                <div
                  style={{
                    marginTop: 6,
                    padding: '8px 10px',
                    borderRadius: 8,
                    background: 'rgba(245, 158, 11, 0.1)',
                    border: '1px solid rgba(245, 158, 11, 0.28)',
                    fontSize: 12,
                    color: 'var(--text-secondary)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 10,
                    flexWrap: 'wrap'
                  }}
                >
                  <span>
                    非误报：Windows 下显式绑定物理网卡发 UDP 会绕过 TUN。当前未以管理员权限运行，防火墙 STUN 阻断尚未激活。
                  </span>
                  {relaunchAsAdmin ? (
                    <button className="btn btn-sm btn-primary" onClick={() => relaunchAsAdmin()}>
                      <ShieldCheck size={12} /> 以管理员重启并自动拦截
                    </button>
                  ) : (
                    <button className="btn btn-sm" onClick={onJumpProtection}>
                      <Wrench size={12} /> 前往防护面板
                    </button>
                  )}
                </div>
              )}
              {(activeProbes.stun.status === 'warn' || activeProbes.stun.status === 'risk') && systemEnv?.isAdmin && !hasStunFirewallRule && (
                <div
                  style={{
                    marginTop: 6,
                    padding: '8px 10px',
                    borderRadius: 8,
                    background: 'rgba(245, 158, 11, 0.1)',
                    border: '1px solid rgba(245, 158, 11, 0.28)',
                    fontSize: 12,
                    color: 'var(--text-secondary)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 10,
                    flexWrap: 'wrap'
                  }}
                >
                  <span>当前尚未启用 ExitGuard STUN UDP 出站防火墙阻断规则，开启后可拦截物理网卡绕过。</span>
                  <button className="btn btn-sm btn-primary" onClick={onJumpProtection}>
                    <Wrench size={12} /> 前往开启拦截
                  </button>
                </div>
              )}
            </div>

            <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>4. 本地 127.0.0.1 代理端口扫描</strong>
                <span className="pill pill-info">
                  监听 {activeProbes.localPorts.openCount} / {activeProbes.localPorts.scannedCount}
                </span>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{activeProbes.localPorts.summary}</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                {activeProbes.localPorts.openPorts.length > 0
                  ? activeProbes.localPorts.openPorts.map((p) => `${p.port} (${p.hint})`).join(' · ')
                  : '无常见代理监听端口'}
              </div>
            </div>

            {activeProbes.terminal && (
              <>
                <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>5. 终端代理环境变量与 Git 代理校验</strong>
                    <span className={`pill pill-${activeProbes.terminal.proxyEnvStatus}`}>
                      {activeProbes.terminal.proxyEnvStatus === 'risk'
                        ? '配置异常'
                        : activeProbes.terminal.proxyEnvStatus === 'warn'
                          ? '注意直连'
                          : '正常'}
                    </span>
                  </div>
                  <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{activeProbes.terminal.proxyEnvSummary}</div>
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    {activeProbes.terminal.proxyChecks.length > 0
                      ? activeProbes.terminal.proxyChecks
                          .map((p) => `${p.source}=${p.host}:${p.port} (${p.reachable ? `可达 ${p.latencyMs}ms` : `不通:${p.error}`})`)
                          .join(' | ')
                      : 'HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / git.proxy 均为空'}
                  </div>
                </div>

                <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>6. 终端 TLS 校验与 TZ / LANG 环境变量</strong>
                    <span className={`pill pill-${activeProbes.terminal.tlsEnvStatus}`}>
                      {activeProbes.terminal.tlsEnvStatus === 'warn' ? '需注意' : activeProbes.terminal.tlsEnvStatus === 'info' ? '信息' : '正常'}
                    </span>
                  </div>
                  <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{activeProbes.terminal.tlsEnvSummary}</div>
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    TLS校验: {activeProbes.terminal.tlsInsecure ? '已禁用(危险)' : '正常'} | 自定义CA: {activeProbes.terminal.customCa.join(', ') || '无'} | TZ: {activeProbes.terminal.envTz || '跟随系统'}
                  </div>
                </div>
              </>
            )}
          </div>
        )}
      </div>

      {/* Browser Signal Inspection Table */}
      <div className="card">
        <div className="card-header" style={{ flexWrap: 'wrap' }}>
          <h2 className="card-title">
            <ShieldCheck size={16} color="var(--accent-emerald)" />{' '}
            {isElectronHost
              ? realBrowserAudit
                ? `外部真实浏览器检测明细（已同步 · ${new Date(realBrowserAudit.sampledAt).toLocaleTimeString()}）`
                : '外部真实浏览器检测（待在日常浏览器打开）'
              : '当前浏览器环境信号明细（点击任意行展开说明）'}
          </h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <div className="platform-pills">
              {(['all', 'risk', 'warn', 'ok'] as const).map((k) => (
                <button
                  key={k}
                  className={`platform-pill ${filter === k ? 'active' : ''}`}
                  onClick={() => setFilter(k)}
                >
                  {k === 'all' ? '全部' : k === 'risk' ? '高风险' : k === 'warn' ? '警告' : '通过'}
                </button>
              ))}
            </div>
            <div style={{ position: 'relative' }}>
              <Search size={13} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }} />
              <input
                className="input"
                style={{ paddingLeft: 28, width: 190 }}
                placeholder="筛选信号或关键词…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
          </div>
        </div>

        {isElectronHost && !realBrowserAudit ? (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', color: 'var(--text-secondary)', fontSize: 13 }}>
            <span>
              为避免误报，桌面端已停用对自身 Electron 内置窗口的浏览器自检。点击右侧按钮在你的日常 Chrome / Edge 打开一次，即可把真实浏览器的检测结果同步回这里和复盘报告。
            </span>
            {openInBrowser && (
              <button className="btn btn-primary btn-sm" onClick={() => openInBrowser()}>
                在日常浏览器打开检测
              </button>
            )}
          </div>
        ) : (
        <div className="signal-list">
          {filteredSignals.map((sig) => {
            const open = expandedId === sig.id;
            const feas = FEASIBILITY_TEXT[sig.feasibility];
            return (
              <div key={sig.id} className="signal-row">
                <div className="signal-head" onClick={() => setExpandedId(open ? null : sig.id)}>
                  <div>
                    <span className={`pill pill-${sig.status}`}>
                      {sig.status === 'risk' ? '高风险' : sig.status === 'warn' ? '警告' : sig.status === 'ok' ? '通过' : '信息'}
                    </span>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: 13.5 }}>{sig.label}</div>
                  <div className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {maskIpsInText(sig.value, hideIp)}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className={`pill ${feas.cls}`} style={{ fontSize: 10.5 }}>
                      {feas.label}
                    </span>
                    {open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                  </div>
                </div>

                {open && (
                  <div className="signal-detail">
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
                      <div>
                        <strong>实际采样值：</strong>
                        <span className="mono" style={{ color: 'var(--text-primary)' }}>{maskIpsInText(sig.value, hideIp)}</span>
                      </div>
                      <span className={`pill ${feas.cls}`}>{feas.label}</span>
                    </div>
                    <div style={{ marginBottom: 6 }}>
                      <strong>触发规则说明：</strong> {sig.reason}
                    </div>
                    <div style={{ marginBottom: 10 }}>
                      <strong>建议处理方式：</strong> {sig.guidance}
                    </div>
                    <div style={{ display: 'flex', gap: 8 }}>
                      {sig.feasibility === 'auto' && (
                        <button className="btn btn-sm btn-primary" onClick={onJumpProtection}>
                          <Wrench size={13} /> 前往本机防护执行处理
                        </button>
                      )}
                      <button className="btn btn-sm" onClick={onRescanBrowser}>
                        <RefreshCw size={13} /> 立即复检
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
        )}
      </div>
    </div>
  );
};
