import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Eye,
  EyeOff,
  FileSearch,
  Globe,
  Power,
  Radar,
  Shield,
  ShieldCheck,
  Sliders
} from 'lucide-react';
import { apiGet, apiPost, setSessionToken } from './api';
import { runBrowserSignalsAudit } from './detection/browserSignals';
import { OverviewTab } from './components/OverviewTab';
import { ChecksTab } from './components/ChecksTab';
import { ExitRulesTab } from './components/ExitRulesTab';
import { ProtectionTab } from './components/ProtectionTab';
import { AuditSanitizerTab } from './components/AuditSanitizerTab';
import type {
  ActiveProbes,
  AnchorMode,
  BrowserAuditResult,
  ExitInfo,
  LocalClientsInfo,
  PersistedState,
  PlatformId,
  RealBrowserAuditSnapshot,
  SystemEnv
} from './types';

type TabId = 'overview' | 'checks' | 'exit' | 'protection' | 'audit';

interface SessionResponse {
  ok: boolean;
  token: string;
  version: string;
  systemEnv: SystemEnv;
  state: PersistedState;
  activeProbes?: ActiveProbes | null;
  localClients?: LocalClientsInfo | null;
  firewallRules?: Array<{ key?: string; name: string; label: string }>;
  realBrowserAudit?: RealBrowserAuditSnapshot | null;
  hostsLock: { locked: boolean; lockedDomains: string[]; path: string };
  browsers: Array<{ id: string; name: string; executablePath: string }>;
  timezones: Array<{ id: string; label: string }>;
  backups: Array<{ id: string; label: string; createdAt: string | null; hasHosts: boolean; originalTimezone: string | null }>;
}

interface ScanResponse {
  systemEnv: SystemEnv;
  exitInfo: ExitInfo;
  activeProbes: ActiveProbes;
  localClients: LocalClientsInfo;
  hostsLock: { locked: boolean; lockedDomains: string[]; path: string };
  firewallRules: Array<{ key?: string; name: string; label: string }>;
  realBrowserAudit?: RealBrowserAuditSnapshot | null;
  browsers: Array<{ id: string; name: string; executablePath: string }>;
  backups: Array<{ id: string; label: string; createdAt: string | null; hasHosts: boolean; originalTimezone: string | null }>;
  state: PersistedState;
}

const ALL_PLATFORMS: Array<{ id: PlatformId; label: string }> = [
  { id: 'claude', label: 'Claude' },
  { id: 'openai', label: 'OpenAI / Codex' },
  { id: 'gemini', label: 'Gemini' }
];

export function App() {
  const [tab, setTab] = useState<TabId>('overview');
  const [connected, setConnected] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [togglingProtection, setTogglingProtection] = useState(false);
  const [hideIp, setHideIp] = useState(false);

  const [browserAudit, setBrowserAudit] = useState<BrowserAuditResult | null>(null);
  const [realBrowserAudit, setRealBrowserAudit] = useState<RealBrowserAuditSnapshot | null>(null);
  const [systemEnv, setSystemEnv] = useState<SystemEnv | null>(null);
  const [state, setState] = useState<PersistedState | null>(null);
  const [exitInfo, setExitInfo] = useState<ExitInfo | null>(null);
  const [activeProbes, setActiveProbes] = useState<ActiveProbes | null>(null);
  const [localClients, setLocalClients] = useState<LocalClientsInfo | null>(null);
  const [hostsLock, setHostsLock] = useState<{ locked: boolean; lockedDomains: string[]; path: string } | null>(null);
  const [firewallRules, setFirewallRules] = useState<Array<{ key?: string; name: string; label: string }>>([]);
  const [browsers, setBrowsers] = useState<Array<{ id: string; name: string; executablePath: string }>>([]);
  const [timezones, setTimezones] = useState<Array<{ id: string; label: string }>>([]);
  const [backups, setBackups] = useState<Array<{ id: string; label: string; createdAt: string | null; hasHosts: boolean; originalTimezone: string | null }>>([]);
  const [toast, setToast] = useState<string>('');

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((prev) => (prev === msg ? '' : prev));
    }, 4200);
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const s = await apiGet<SessionResponse>('/api/session');
      setSessionToken(s.token);
      setConnected(true);
      setSystemEnv(s.systemEnv);
      setState(s.state);
      if (s.state.lastExit) setExitInfo(s.state.lastExit);
      if (s.activeProbes) setActiveProbes(s.activeProbes);
      if (s.localClients) setLocalClients(s.localClients);
      if (s.firewallRules) setFirewallRules(s.firewallRules);
      if (s.realBrowserAudit) setRealBrowserAudit(s.realBrowserAudit);
      setHostsLock(s.hostsLock);
      setBrowsers(s.browsers);
      setTimezones(s.timezones);
      setBackups(s.backups);
      return s;
    } catch {
      setConnected(false);
      return null;
    }
  }, []);

  const rescanBrowser = useCallback(async () => {
    const b = await runBrowserSignalsAudit();
    setBrowserAudit(b);
    return b;
  }, []);

  const runFullScan = useCallback(async () => {
    setScanning(true);
    try {
      const b = await rescanBrowser();
      const res = await apiPost<ScanResponse>('/api/scan', {
        browserSignals: b.signals,
        browserHost: b.isElectronHost ? 'electron' : 'browser'
      });
      setSystemEnv(res.systemEnv);
      setExitInfo(res.exitInfo);
      setActiveProbes(res.activeProbes);
      setLocalClients(res.localClients);
      setHostsLock(res.hostsLock);
      setFirewallRules(res.firewallRules);
      if (res.realBrowserAudit !== undefined) setRealBrowserAudit(res.realBrowserAudit);
      setBrowsers(res.browsers);
      setBackups(res.backups);
      setState(res.state);
      notify('全量环境检测与主动负向探测完成');
    } catch (err) {
      notify(err instanceof Error ? err.message : '检测失败，请确认本机助手已启动');
    } finally {
      setScanning(false);
    }
  }, [rescanBrowser, notify]);

  useEffect(() => {
    (async () => {
      const s = await refreshSession();
      const b = await rescanBrowser();
      if (s?.ok) {
        setScanning(true);
        try {
          const res = await apiPost<ScanResponse>('/api/scan', {
            browserSignals: b.signals,
            browserHost: b.isElectronHost ? 'electron' : 'browser'
          });
          setSystemEnv(res.systemEnv);
          setExitInfo(res.exitInfo);
          setActiveProbes(res.activeProbes);
          setLocalClients(res.localClients);
          setHostsLock(res.hostsLock);
          setFirewallRules(res.firewallRules);
          if (res.realBrowserAudit !== undefined) setRealBrowserAudit(res.realBrowserAudit);
          setBrowsers(res.browsers);
          setBackups(res.backups);
          setState(res.state);
        } catch {
          // keep partial session loaded
        } finally {
          setScanning(false);
        }
      }
    })();
  }, [refreshSession, rescanBrowser]);

  const updateSettings = async (patch: Partial<PersistedState['settings']>) => {
    try {
      const res = await apiPost<{ ok: boolean; settings: PersistedState['settings'] }>('/api/settings', patch);
      setState((prev) => (prev ? { ...prev, settings: res.settings } : prev));
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存设置失败');
    }
  };

  const togglePlatform = async (id: PlatformId) => {
    const current = state?.settings.platforms || ['claude', 'openai', 'gemini'];
    const exists = current.includes(id);
    const next = exists ? current.filter((p) => p !== id) : [...current, id];
    if (next.length === 0) {
      notify('至少保留一个目标 AI 平台');
      return;
    }
    await updateSettings({ platforms: next });
  };

  const handleToggleProtection = async () => {
    if (!state) return;
    setTogglingProtection(true);
    try {
      const enable = !state.protection.active;
      const res = await apiPost<{
        ok: boolean;
        details: string[];
        hostsLock: { locked: boolean; lockedDomains: string[]; path: string };
        firewallRules: Array<{ key?: string; name: string; label: string }>;
        state: PersistedState;
      }>('/api/protection/toggle', { enable });
      setHostsLock(res.hostsLock);
      setFirewallRules(res.firewallRules);
      setState(res.state);
      notify(res.details.join('；') || (enable ? '已开启环境防护' : '已关闭环境防护并回滚'));
    } catch (err) {
      notify(err instanceof Error ? err.message : '切换防护失败');
    } finally {
      setTogglingProtection(false);
    }
  };

  const handleQuickLaunchBrowser = async () => {
    try {
      const res = await apiPost<{ ok: boolean; browser?: { name: string }; error?: string }>('/api/protection/browser', {
        browserId: 'auto',
        lang: 'en-US',
        platforms: state?.settings.platforms || ['claude']
      });
      notify(res.ok ? `已启动受管隔离浏览器 (${res.browser?.name})` : res.error || '启动失败');
    } catch (err) {
      notify(err instanceof Error ? err.message : '启动受管浏览器失败');
    }
  };

  const effectiveBrowserAudit = browserAudit?.isElectronHost ? realBrowserAudit : browserAudit;

  const riskBadgeCount =
    (effectiveBrowserAudit?.signals.filter((s) => s.status === 'risk').length || 0) +
    (activeProbes
      ? [
          activeProbes.tun.tunReady || activeProbes.proxy.effectiveProxyUrl ? 'ok' : 'risk',
          activeProbes.ipv6.status,
          activeProbes.udp53.status,
          activeProbes.stun.status,
          activeProbes.terminal?.proxyEnvStatus || 'ok',
          activeProbes.terminal?.tlsEnvStatus || 'ok'
        ].filter((s) => s === 'risk').length
      : 0);

  return (
    <div className="app-shell">
      {/* Left Rail */}
      <aside className="sidebar">
        <div className="brand-block">
          <div className="brand-mark">
            <ShieldCheck size={20} />
          </div>
          <div>
            <div className="brand-title">ExitGuard</div>
            <div className="brand-sub">出口卫士 · v1.9</div>
          </div>
        </div>

        <nav className="nav-list">
          <button className={`nav-item ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}>
            <Activity size={16} /> 概览总控
          </button>
          <button className={`nav-item ${tab === 'checks' ? 'active' : ''}`} onClick={() => setTab('checks')}>
            <Radar size={16} /> 检测与负向探测
            {riskBadgeCount > 0 && <span className="nav-badge">{riskBadgeCount}</span>}
          </button>
          <button className={`nav-item ${tab === 'exit' ? 'active' : ''}`} onClick={() => setTab('exit')}>
            <Globe size={16} /> 出口锚定与规则
          </button>
          <button className={`nav-item ${tab === 'protection' ? 'active' : ''}`} onClick={() => setTab('protection')}>
            <Sliders size={16} /> 本机防护与修复
          </button>
          <button className={`nav-item ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>
            <FileSearch size={16} /> 复盘报告与清洗
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="client-card">
            <div className="client-card-title">
              <span>本机 AI 环境档案</span>
              <span className="mono">只读</span>
            </div>
            <div className="client-row">
              <span>Claude / CLI</span>
              <span className="mono" style={{ color: localClients?.claude.cliDirExists || localClients?.claude.desktopInstalled ? 'var(--accent-emerald)' : 'var(--text-muted)' }}>
                {localClients ? (localClients.claude.cliDirExists || localClients.claude.desktopInstalled ? `已检出 · MCP:${localClients.claude.mcpServerCount}` : '未安装') : '--'}
              </span>
            </div>
            <div className="client-row">
              <span>OpenAI / Codex</span>
              <span className="mono" style={{ color: localClients?.openai.codexDirExists ? 'var(--accent-emerald)' : 'var(--text-muted)' }}>
                {localClients ? (localClients.openai.codexDirExists ? '已检出' : '未检出') : '--'}
              </span>
            </div>
            <div className="client-row">
              <span>Gemini CLI</span>
              <span className="mono" style={{ color: localClients?.gemini.geminiDirExists ? 'var(--accent-emerald)' : 'var(--text-muted)' }}>
                {localClients ? (localClients.gemini.geminiDirExists ? '已检出' : '未检出') : '--'}
              </span>
            </div>
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', padding: '0 4px' }}>
            127.0.0.1 本地回环运行 · 零云端上传 · 仅做本机实测与防护
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <div className="helper-pill">
              <span className={`pulse-dot ${connected ? '' : 'offline'}`} />
              <span>{connected ? '本机助手已连接 (127.0.0.1)' : '本机助手未连接'}</span>
            </div>

            <div className="platform-pills" title="点击切换目标检测与保护平台">
              {ALL_PLATFORMS.map((p) => {
                const active = (state?.settings.platforms || ['claude', 'openai', 'gemini']).includes(p.id);
                return (
                  <button
                    key={p.id}
                    className={`platform-pill ${active ? 'active' : ''}`}
                    onClick={() => togglePlatform(p.id)}
                  >
                    {p.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="topbar-actions">
            <button
              className="btn btn-ghost btn-sm"
              onClick={() => setHideIp((v) => !v)}
              title="截图分享时隐藏真实出口 IP"
            >
              {hideIp ? <EyeOff size={14} /> : <Eye size={14} />}
              {hideIp ? '已隐藏 IP' : '隐藏 IP'}
            </button>
            <button className="btn" onClick={runFullScan} disabled={scanning || !connected}>
              <Radar size={15} /> {scanning ? '检测中…' : '全量检测'}
            </button>
            <button
              className={`btn ${state?.protection.active ? 'btn-danger' : 'btn-primary'}`}
              disabled={togglingProtection || !connected}
              onClick={handleToggleProtection}
            >
              <Power size={15} />
              {state?.protection.active ? '关闭防护并回滚' : '启动环境防护'}
            </button>
          </div>
        </header>

        <main className="workspace">
          {tab === 'overview' && (
            <OverviewTab
              browserAudit={browserAudit}
              realBrowserAudit={realBrowserAudit}
              activeProbes={activeProbes}
              exitInfo={exitInfo}
              systemEnv={systemEnv}
              state={state}
              hostsLocked={Boolean(hostsLock?.locked)}
              hideIp={hideIp}
              onJumpTab={(t) => setTab(t as TabId)}
              onLaunchBrowser={handleQuickLaunchBrowser}
              onRunScan={runFullScan}
              onResetCounters={async () => {
                try {
                  const res = await apiPost<{ ok: boolean; state: PersistedState }>('/api/counters/reset');
                  setState(res.state);
                  notify('已清零漂移与掉线计数');
                } catch (err) {
                  notify(err instanceof Error ? err.message : '清零计数失败');
                }
              }}
              scanning={scanning}
            />
          )}

          {tab === 'checks' && (
            <ChecksTab
              browserAudit={browserAudit}
              realBrowserAudit={realBrowserAudit}
              activeProbes={activeProbes}
              onRescanBrowser={rescanBrowser}
              onRunFullScan={runFullScan}
              onJumpProtection={() => setTab('protection')}
              scanning={scanning}
            />
          )}

          {tab === 'exit' && (
            <ExitRulesTab
              exitInfo={exitInfo}
              state={state}
              activeProbes={activeProbes}
              browserAudit={browserAudit}
              onRefreshExit={async () => {
                const res = await apiPost<{
                  exitInfo: ExitInfo;
                  hostsLock?: { locked: boolean; lockedDomains: string[]; path: string };
                  firewallRules?: Array<{ key?: string; name: string; label: string }>;
                  state: PersistedState;
                }>('/api/exit/check');
                setExitInfo(res.exitInfo);
                if (res.hostsLock) setHostsLock(res.hostsLock);
                if (res.firewallRules) setFirewallRules(res.firewallRules);
                setState(res.state);
                notify(res.exitInfo.ok ? `当前出口: ${res.exitInfo.countryCode} · ${res.exitInfo.ip}` : res.exitInfo.assessment);
              }}
              onUpdateAnchor={async (mode: AnchorMode) => {
                try {
                  const res = await apiPost<{ ok: boolean; state: PersistedState }>('/api/anchor', { mode, exitInfo });
                  setState(res.state);
                  notify(mode === 'off' ? '已关闭出口锚定' : `出口锚定已更新为: ${mode}`);
                } catch (err) {
                  notify(err instanceof Error ? err.message : '设置锚点失败');
                }
              }}
              onUpdateSettings={updateSettings}
              onCaptureBaseline={async () => {
                try {
                  const res = await apiPost<{ ok: boolean; baseline: PersistedState['baseline'] }>('/api/baseline/capture', {
                    browserRiskCount: browserAudit?.riskCount || 0,
                    browserWarnCount: browserAudit?.warnCount || 0
                  });
                  setState((prev) => (prev ? { ...prev, baseline: res.baseline } : prev));
                  notify('已捕获防护前基线快照');
                } catch (err) {
                  notify(err instanceof Error ? err.message : '基线捕获失败');
                }
              }}
              notify={notify}
            />
          )}

          {tab === 'protection' && (
            <ProtectionTab
              systemEnv={systemEnv}
              exitInfo={exitInfo}
              state={state}
              hostsLock={hostsLock}
              firewallRules={firewallRules}
              browsers={browsers}
              timezones={timezones}
              backups={backups}
              onRefreshSession={async () => {
                await refreshSession();
              }}
              onUpdateSettings={updateSettings}
              notify={notify}
            />
          )}

          {tab === 'audit' && (
            <AuditSanitizerTab
              browserSignals={browserAudit?.signals || []}
              browserHost={browserAudit?.isElectronHost ? 'electron' : 'browser'}
              maskSensitive={state?.settings.maskSensitiveInReport ?? true}
              onToggleMask={(val) => updateSettings({ maskSensitiveInReport: val })}
              notify={notify}
            />
          )}
        </main>
      </div>

      {toast && (
        <div className="toast">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Shield size={15} color="var(--accent-cyan)" />
            <span>{toast}</span>
          </div>
        </div>
      )}
    </div>
  );
}
export default App;
