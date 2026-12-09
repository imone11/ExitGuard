import React, { useEffect, useState } from 'react';
import { Anchor, Camera, Copy, FileCode2, GitCompare, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiPost } from '../api';
import type { ActiveProbes, AnchorMode, BrowserAuditResult, ExitInfo, PersistedState, PlatformEvalResult, PlatformId, PlatformPolicy, SystemEnv } from '../types';

interface Props {
  exitInfo: ExitInfo | null;
  systemEnv?: SystemEnv | null;
  state: PersistedState | null;
  platformResults: Record<string, PlatformEvalResult>;
  activeProbes: ActiveProbes | null;
  browserAudit: BrowserAuditResult | null;
  hideIp?: boolean;
  onRefreshExit: () => Promise<void>;
  onUpdateAnchor: (mode: AnchorMode) => Promise<void>;
  onUpdateSettings: (patch: Partial<PersistedState['settings']>) => Promise<void>;
  onCaptureBaseline: () => Promise<void>;
  notify: (msg: string) => void;
}

function fmtIp(ip: string | undefined, hide: boolean) {
  if (!ip) return '--';
  if (!hide) return ip;
  const p = ip.split('.');
  return p.length === 4 ? `${p[0]}.${p[1]}.*.*` : `${ip.slice(0, 6)}***`;
}

const PLATFORM_LABELS: Record<PlatformId, string> = {
  claude: 'Claude (claude.ai)',
  openai: 'OpenAI / Codex (chatgpt.com)',
  gemini: 'Gemini (gemini.google.com)'
};

export const ExitRulesTab: React.FC<Props> = ({
  exitInfo,
  systemEnv,
  state,
  platformResults,
  activeProbes,
  browserAudit,
  hideIp = false,
  onRefreshExit,
  onUpdateAnchor,
  onUpdateSettings,
  onCaptureBaseline,
  notify
}) => {
  const [ruleTab, setRuleTab] = useState<'yaml' | 'js'>('yaml');
  const [proxyGroup, setProxyGroup] = useState(state?.settings.proxyGroupName || 'AI-Dedicated');
  const [blockQuic, setBlockQuic] = useState(true);
  const [ruleOutput, setRuleOutput] = useState<{ yaml: string; jsOverride: string; ruleCount: number } | null>(null);
  const [checkingExit, setCheckingExit] = useState(false);
  const [policyDrafts, setPolicyDrafts] = useState<Record<PlatformId, { enabled: boolean; countriesText: string; ipsText: string }>>({
    claude: { enabled: false, countriesText: '', ipsText: '' },
    openai: { enabled: false, countriesText: '', ipsText: '' },
    gemini: { enabled: false, countriesText: '', ipsText: '' }
  });

  useEffect(() => {
    const pp = state?.settings.platformPolicies;
    if (!pp) return;
    setPolicyDrafts({
      claude: {
        enabled: Boolean(pp.claude?.enabled),
        countriesText: (pp.claude?.allowedCountries || []).join(', '),
        ipsText: (pp.claude?.allowedIps || []).join(', ')
      },
      openai: {
        enabled: Boolean(pp.openai?.enabled),
        countriesText: (pp.openai?.allowedCountries || []).join(', '),
        ipsText: (pp.openai?.allowedIps || []).join(', ')
      },
      gemini: {
        enabled: Boolean(pp.gemini?.enabled),
        countriesText: (pp.gemini?.allowedCountries || []).join(', '),
        ipsText: (pp.gemini?.allowedIps || []).join(', ')
      }
    });
  }, [state?.settings.platformPolicies]);

  const handleSavePlatformPolicies = async () => {
    const payload = {} as Record<PlatformId, PlatformPolicy>;
    for (const id of ['claude', 'openai', 'gemini'] as PlatformId[]) {
      const d = policyDrafts[id];
      payload[id] = {
        enabled: d.enabled,
        allowedCountries: d.countriesText
          .split(/[\s,，;]+/)
          .map((s) => s.trim().toUpperCase())
          .filter((s) => /^[A-Z]{2}$/.test(s)),
        allowedIps: d.ipsText
          .split(/[\s,，;]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      };
    }
    await onUpdateSettings({ platformPolicies: payload });
    notify('已保存分平台独立白名单策略（越界时仅精准隔离对应平台）');
  };

  const platforms: PlatformId[] = state?.settings.platforms || ['claude', 'openai', 'gemini'];

  useEffect(() => {
    apiPost<{ yaml: string; jsOverride: string; ruleCount: number }>('/api/clash-rules', {
      platforms,
      proxyGroup,
      blockQuic,
      includeProcesses: true
    })
      .then(setRuleOutput)
      .catch(() => {});
  }, [platforms.join(','), proxyGroup, blockQuic]);

  const handleCopyRule = async () => {
    if (!ruleOutput) return;
    const text = ruleTab === 'yaml' ? ruleOutput.yaml : ruleOutput.jsOverride;
    await navigator.clipboard.writeText(text);
    notify(`已复制 ${ruleTab === 'yaml' ? 'Clash YAML 规则' : 'FlClash/Verge JS 覆写脚本'} 到剪贴板`);
  };

  const baseline = state?.baseline;

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">出口锚定与分流规则</h1>
          <p className="section-desc">
            锁定公网出口锚点与漂移熔断策略，对比防护前后基线，并生成 AI 专用 Clash / Verge 规则。
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button
            className="btn btn-primary"
            disabled={checkingExit}
            onClick={async () => {
              setCheckingExit(true);
              try {
                await onRefreshExit();
              } finally {
                setCheckingExit(false);
              }
            }}
          >
            <RefreshCw size={14} /> {checkingExit ? '采样中…' : '立即检测出口'}
          </button>
          <button className="btn" onClick={onCaptureBaseline}>
            <Camera size={14} /> 记录防护前基线
          </button>
        </div>
      </div>

      {/* Exit Info + Anchor Controls */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Anchor size={16} color="var(--accent-cyan)" /> 当前公网出口与锚定策略
            </h2>
            {exitInfo && (
              <span className={`pill pill-${exitInfo.riskLevel}`}>
                {exitInfo.ok ? `${exitInfo.countryCode} · ${exitInfo.source}` : '未获取'}
              </span>
            )}
          </div>

          {exitInfo?.ok ? (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 14 }}>
              <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 2 }}>
                <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>出口 IPv4</span>
                <span className="mono" style={{ fontSize: 15, fontWeight: 700 }}>{fmtIp(exitInfo.ip, hideIp)}</span>
              </div>
              <div className="toggle-row" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 2 }}>
                <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>地理归属 / 时区</span>
                <span className="mono" style={{ fontSize: 13 }}>
                  {exitInfo.countryCode} · {exitInfo.city || exitInfo.region} ({exitInfo.timezone || '--'})
                </span>
              </div>
              <div className="toggle-row" style={{ gridColumn: '1 / -1', flexDirection: 'column', alignItems: 'flex-start', gap: 2 }}>
                <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>ASN / 运营商组织</span>
                <span className="mono" style={{ fontSize: 12.5 }}>{exitInfo.asn} {exitInfo.org || '未知'}</span>
              </div>
            </div>
          ) : (
            <div style={{ color: 'var(--text-muted)', marginBottom: 14, fontSize: 13 }}>
              {exitInfo?.assessment || '点击右上角「立即检测出口」获取当前公网 IP 与地区信息。'}
            </div>
          )}

          <div style={{ marginBottom: 10, fontSize: 12.5, color: 'var(--text-secondary)' }}>
            <strong>出口锚定模式：</strong>
            {state?.settings.anchor.mode === 'off'
              ? '未开启'
              : `已锁定 (${state?.settings.anchor.mode}) → ${state?.settings.anchor.countryCode} / ${state?.settings.anchor.city || state?.settings.anchor.region} / ${fmtIp(state?.settings.anchor.ip, hideIp)}`}
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7, marginBottom: 14 }}>
            {([
              ['off', '关闭锚定'],
              ['country', '锁定国家'],
              ['region', '锁定州省'],
              ['city', '锁定城市'],
              ['ip', '锁定精确 IPv4']
            ] as const).map(([mode, label]) => (
              <button
                key={mode}
                className={`btn btn-sm ${state?.settings.anchor.mode === mode ? 'btn-primary' : ''}`}
                onClick={() => onUpdateAnchor(mode)}
              >
                {label}
              </button>
            ))}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>出口漂移自动硬熔断（防火墙秒掐断旧连接 + Per-App + hosts + 刷 DNS）</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  监测到出口偏离锚点或落入受限区时，自动封锁目标 AI 活动 IP 与受管桌面应用出站、锁 hosts 并刷新系统 DNS（不重启浏览器、不删记录/Cookie）。
                </div>
              </div>
              <input
                type="checkbox"
                checked={Boolean(state?.settings.driftHardCut)}
                onChange={(e) => onUpdateSettings({ driftHardCut: e.target.checked })}
              />
            </div>

            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>受限区 Fail-Closed 兜底防护（推荐）</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  即使未设置出口锚点，只要主出口或 Claude/ChatGPT 多视角落入受限地区（CN/HK/RU 等），立即触发告警并在开启硬熔断时 1 次秒断。
                </div>
              </div>
              <input
                type="checkbox"
                checked={state?.settings.failClosedRestricted ?? true}
                onChange={(e) => onUpdateSettings({ failClosedRestricted: e.target.checked })}
              />
            </div>

            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>常规漂移防抖确认次数（防网络抖动误熔断）</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  单次超时记为未验证（unverified）不误杀；常规国家/城市/IP 漂移需连续确认达标才合闸（受限区与 TUN 掉线始终即时响应）。
                </div>
              </div>
              <select
                className="select"
                style={{ width: 118 }}
                value={state?.settings.driftDebounceCount ?? 2}
                onChange={(e) => onUpdateSettings({ driftDebounceCount: Number(e.target.value) })}
              >
                <option value={1}>1 次 (即时)</option>
                <option value={2}>连续 2 次 (推荐)</option>
                <option value={3}>连续 3 次</option>
              </select>
            </div>

            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>回归合规节点后自动解锁恢复</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  硬熔断合闸后，若切回合规节点并连续 2 次通过核验，自动移除熔断隔离、恢复 hosts 并弹出桌面通知。
                </div>
              </div>
              <input
                type="checkbox"
                checked={state?.settings.autoRecoverOnCompliant ?? true}
                onChange={(e) => onUpdateSettings({ autoRecoverOnCompliant: e.target.checked })}
              />
            </div>

            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>严禁探针静默回退裸连（支持 HTTP / SOCKS5）</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  未检测到 TUN 且无代理、或配置的代理失效时，拒绝回退直连探测 AI 域名，防止探针本身暴露真实公网 IP。
                </div>
              </div>
              <input
                type="checkbox"
                checked={state?.settings.noDirectFallback ?? true}
                onChange={(e) => onUpdateSettings({ noDirectFallback: e.target.checked })}
              />
            </div>
          </div>
        </div>

        {/* Before/After Baseline Comparison */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <GitCompare size={16} color="var(--accent-emerald)" /> 防护前后基线对比
            </h2>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
              {baseline ? `基线采样: ${new Date(baseline.capturedAt).toLocaleString()}` : '尚未记录基线'}
            </span>
          </div>

          {!baseline ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
              建议在开启防护前点击右上角「记录防护前基线」，随后在调整代理/防火墙/时区后即可在此对比每项指标的前后变化。
            </div>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>监测维度</th>
                  <th>防护前基线</th>
                  <th>当前状态</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>浏览器高风险项</td>
                  <td className="mono">{baseline.browserRiskCount} 项</td>
                  <td className="mono" style={{ color: (browserAudit?.riskCount ?? 0) <= baseline.browserRiskCount ? 'var(--accent-emerald)' : 'var(--accent-crimson)' }}>
                    {browserAudit ? `${browserAudit.riskCount} 项` : '--'}
                  </td>
                </tr>
                <tr>
                  <td>出口地区 / IP</td>
                  <td className="mono">{baseline.exitCountry || '--'} · {fmtIp(baseline.exitIp, hideIp)}</td>
                  <td className="mono">{exitInfo?.countryCode || '--'} · {fmtIp(exitInfo?.ip, hideIp)}</td>
                </tr>
                <tr>
                  <td>TUN 虚拟网卡</td>
                  <td>{baseline.tunReady ? '就绪' : '未就绪'}</td>
                  <td>{activeProbes ? (activeProbes.tun.tunReady ? '就绪' : '未就绪') : '--'}</td>
                </tr>
                <tr>
                  <td>IPv6 直连暴露</td>
                  <td>{baseline.ipv6Exposed ? '暴露' : '阻断'}</td>
                  <td>{activeProbes ? (activeProbes.ipv6.exposed ? '暴露' : '阻断') : '--'}</td>
                </tr>
                <tr>
                  <td>UDP/53 国内漏流</td>
                  <td>{baseline.udp53Leaking ? '漏流' : '安全'}</td>
                  <td>{activeProbes ? (activeProbes.udp53.cnResponded ? '漏流' : '安全') : '--'}</td>
                </tr>
                <tr>
                  <td>系统时区</td>
                  <td className="mono">{baseline.timezone || '--'}</td>
                  <td className="mono">{systemEnv?.windowsTimezone || systemEnv?.ianaTimezone || Intl.DateTimeFormat().resolvedOptions().timeZone}</td>
                </tr>
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Per-Platform Independent Allowlist Matrix */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header" style={{ flexWrap: 'wrap' }}>
          <h2 className="card-title">
            <Anchor size={16} color="var(--accent-cyan)" /> 分平台独立白名单策略（Per-Target 精准隔离，互不连坐）
          </h2>
          <div style={{ display: 'flex', gap: 8 }}>
            {exitInfo?.ok && exitInfo.countryCode && (
              <button
                className="btn btn-sm"
                onClick={() => {
                  const code = exitInfo.countryCode;
                  setPolicyDrafts((prev) => ({
                    claude: { ...prev.claude, countriesText: prev.claude.countriesText || code },
                    openai: { ...prev.openai, countriesText: prev.openai.countriesText || code },
                    gemini: { ...prev.gemini, countriesText: prev.gemini.countriesText || code }
                  }));
                }}
              >
                填入当前国家 ({exitInfo.countryCode})
              </button>
            )}
            <button className="btn btn-sm btn-primary" onClick={handleSavePlatformPolicies}>
              保存分平台策略
            </button>
          </div>
        </div>
        <p style={{ fontSize: 12.5, color: 'var(--text-muted)', marginTop: 0, marginBottom: 12 }}>
          可为 Claude、OpenAI、Gemini 分别设置允许的 ISO 国家码（如 <code>US</code> 或 <code>US, JP, SG</code>）与可选精确 IP 白名单；单个平台越界时硬熔断仅精准隔离该平台域名与桌面应用，不误伤其它平台。
        </p>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {(['claude', 'openai', 'gemini'] as PlatformId[]).map((pid) => {
            const draft = policyDrafts[pid];
            const evalRes = platformResults[pid];
            return (
              <div key={pid} className="toggle-row" style={{ flexWrap: 'wrap', gap: 10 }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 210 }}>
                  <input
                    type="checkbox"
                    checked={draft.enabled}
                    onChange={(e) =>
                      setPolicyDrafts((prev) => ({ ...prev, [pid]: { ...prev[pid], enabled: e.target.checked } }))
                    }
                  />
                  <strong style={{ fontSize: 13 }}>{PLATFORM_LABELS[pid]}</strong>
                </label>
                <input
                  className="input mono"
                  style={{ flex: 1, minWidth: 150 }}
                  placeholder="允许国家码，如 US, GB"
                  value={draft.countriesText}
                  onChange={(e) =>
                    setPolicyDrafts((prev) => ({ ...prev, [pid]: { ...prev[pid], countriesText: e.target.value } }))
                  }
                />
                <input
                  className="input mono"
                  style={{ flex: 1, minWidth: 165 }}
                  placeholder="可选允许 IPv4（留空不限 IP）"
                  value={draft.ipsText}
                  onChange={(e) =>
                    setPolicyDrafts((prev) => ({ ...prev, [pid]: { ...prev[pid], ipsText: e.target.value } }))
                  }
                />
                <span className={`pill ${!draft.enabled ? 'pill-info' : evalRes?.status === 'violated' ? 'pill-risk' : evalRes?.status === 'ok' ? 'pill-ok' : 'pill-info'}`}>
                  {!draft.enabled ? '跟随全局' : evalRes ? (evalRes.status === 'ok' ? `通过 (${evalRes.actualCountry || '--'})` : '已越界') : '待复检'}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Clash / FlClash Rule Generator */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header" style={{ flexWrap: 'wrap' }}>
          <h2 className="card-title">
            <FileCode2 size={16} color="var(--accent-violet)" /> FlClash / Clash Verge / Mihomo 防分裂规则生成器
          </h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <label style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 6 }}>
              策略组名:
              <input
                className="input"
                style={{ width: 145 }}
                value={proxyGroup}
                onChange={(e) => setProxyGroup(e.target.value)}
                onBlur={() => onUpdateSettings({ proxyGroupName: proxyGroup })}
              />
            </label>
            <label style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 5 }}>
              <input type="checkbox" checked={blockQuic} onChange={(e) => setBlockQuic(e.target.checked)} />
              拦截 QUIC (UDP 443)
            </label>
            <div className="platform-pills">
              <button className={`platform-pill ${ruleTab === 'yaml' ? 'active' : ''}`} onClick={() => setRuleTab('yaml')}>
                YAML 规则
              </button>
              <button className={`platform-pill ${ruleTab === 'js' ? 'active' : ''}`} onClick={() => setRuleTab('js')}>
                JS 覆写脚本
              </button>
            </div>
            <button className="btn btn-sm btn-primary" onClick={handleCopyRule}>
              <Copy size={13} /> 复制代码
            </button>
          </div>
        </div>
        <div className="code-block">
          {ruleOutput ? (ruleTab === 'yaml' ? ruleOutput.yaml : ruleOutput.jsOverride) : '正在生成规则…'}
        </div>
      </div>

      {/* Exit History Table */}
      <div className="card">
        <div className="card-header">
          <h2 className="card-title">
            <ShieldAlert size={16} color="var(--accent-amber)" /> 实时出口采样历史（近 {state?.exitHistory?.length || 0} 条）
          </h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 12, color: 'var(--text-secondary)' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input
                type="checkbox"
                checked={Boolean(state?.settings.monitorEnabled)}
                onChange={(e) => onUpdateSettings({ monitorEnabled: e.target.checked })}
              />
              轻量心跳监测（仅 IP 变更时查地区）
            </label>
            <select
              className="select"
              value={state?.settings.monitorIntervalSec || 10}
              onChange={(e) => onUpdateSettings({ monitorIntervalSec: Number(e.target.value) })}
            >
              <option value={5}>每 5 秒 (极速心跳)</option>
              <option value={10}>每 10 秒 (推荐)</option>
              <option value={30}>每 30 秒</option>
              <option value={60}>每 60 秒</option>
              <option value={180}>每 3 分钟</option>
            </select>
          </div>
        </div>
        {!state?.exitHistory?.length ? (
          <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>尚无出口采样历史。</div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>出口 IPv4</th>
                  <th>地区</th>
                  <th>ASN / 组织</th>
                  <th>TUN</th>
                  <th>漂移状态</th>
                </tr>
              </thead>
              <tbody>
                {[...state.exitHistory].reverse().slice(0, 15).map((row, idx) => (
                  <tr key={`${row.at}-${idx}`}>
                    <td className="mono">{new Date(row.at).toLocaleTimeString()}</td>
                    <td className="mono">{fmtIp(row.ip, hideIp)}</td>
                    <td>{row.countryCode} {row.city}</td>
                    <td>{row.org || '--'}</td>
                    <td>{row.tunReady ? <span className="pill pill-ok">TUN</span> : <span className="pill pill-warn">非TUN</span>}</td>
                    <td>{row.drifted ? <span className="pill pill-risk">已漂移</span> : <span className="pill pill-ok">稳定</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
