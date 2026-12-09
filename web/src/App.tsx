import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  Cpu,
  Eye,
  EyeOff,
  FileSearch,
  Globe,
  Palette,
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
import { ManagedAppsTab } from './components/ManagedAppsTab';
import { ExitRulesTab } from './components/ExitRulesTab';
import { ProtectionTab } from './components/ProtectionTab';
import { SystemAlertsTab } from './components/SystemAlertsTab';
import { AuditSanitizerTab } from './components/AuditSanitizerTab';
import type {
  ActiveProbes,
  AiDesktopApp,
  AnchorMode,
  AutoStartStatus,
  BrowserAuditResult,
  CrashRecoveryNotice,
  ExitInfo,
  GeoLocationOption,
  GuardRuntimeStatus,
  JournalSummary,
  LocalClientsInfo,
  ManagedAppsSnapshot,
  PersistedState,
  PlatformEvalResult,
  PlatformId,
  RealBrowserAuditSnapshot,
  SystemEnv,
  WebhookPublicConfig
} from './types';

type TabId = 'overview' | 'checks' | 'apps' | 'exit' | 'protection' | 'system' | 'audit';

interface SessionResponse {
  ok: boolean;
  token: string;
  version: string;
  systemEnv: SystemEnv;
  state: PersistedState;
  guardStatus?: GuardRuntimeStatus | null;
  platformResults?: Record<string, PlatformEvalResult>;
  journal?: JournalSummary | null;
  crashRecoveryNotice?: CrashRecoveryNotice | null;
  aiDesktopApps?: AiDesktopApp[];
  managedApps?: ManagedAppsSnapshot | null;
  webhookConfig?: WebhookPublicConfig | null;
  autoStart?: AutoStartStatus | null;
  geoLocations?: GeoLocationOption[];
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
  guardStatus?: GuardRuntimeStatus | null;
  platformResults?: Record<string, PlatformEvalResult>;
  journal?: JournalSummary | null;
  crashRecoveryNotice?: CrashRecoveryNotice | null;
  aiDesktopApps?: AiDesktopApp[];
  managedApps?: ManagedAppsSnapshot | null;
  webhookConfig?: WebhookPublicConfig | null;
  autoStart?: AutoStartStatus | null;
  activeProbes: ActiveProbes;
  localClients: LocalClientsInfo;
  hostsLock: { locked: boolean; lockedDomains: string[]; path: string };
  firewallRules: Array<{ key?: string; name: string; label: string }>;
  realBrowserAudit?: RealBrowserAuditSnapshot | null;
  browsers: Array<{ id: string; name: string; executablePath: string }>;
  backups: Array<{ id: string; label: string; createdAt: string | null; hasHosts: boolean; originalTimezone: string | null }>;
  state: PersistedState;
}

type ThemeId = 'obsidian' | 'light' | 'midnight' | 'forest' | 'graphite';

const THEME_OPTIONS: Array<{ id: ThemeId; label: string; swatch: string }> = [
  { id: 'obsidian', label: '深空黑', swatch: '#090c11' },
  { id: 'light', label: '极简浅白', swatch: '#f2f5fa' },
  { id: 'midnight', label: '午夜深蓝', swatch: '#0b1e3b' },
  { id: 'forest', label: '墨绿暗夜', swatch: '#0d261f' },
  { id: 'graphite', label: '暖灰炭黑', swatch: '#202125' }
];

const ALL_PLATFORMS: Array<{ id: PlatformId; label: string }> = [
  { id: 'claude', label: 'Claude' },
  { id: 'openai', label: 'OpenAI / Codex' },
  { id: 'gemini', label: 'Gemini' }
];

export function App() {
  const [tab, setTab] = useState<TabId>('overview');
  const [appVersion, setAppVersion] = useState('2.2.7');
  const [connected, setConnected] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [togglingProtection, setTogglingProtection] = useState(false);
  const [hideIp, setHideIp] = useState(false);
  const [theme, setTheme] = useState<ThemeId>(() => {
    const saved = typeof window !== 'undefined' ? window.localStorage.getItem('exitguard.theme') : null;
    return THEME_OPTIONS.some((t) => t.id === saved) ? (saved as ThemeId) : 'obsidian';
  });
  const [ambientStatusBg, setAmbientStatusBg] = useState<boolean>(() => {
    const saved = typeof window !== 'undefined' ? window.localStorage.getItem('exitguard.ambientBg') : null;
    return saved === null ? true : saved === '1';
  });
  const [themeMenuOpen, setThemeMenuOpen] = useState(false);
  const themeMenuRef = useRef<HTMLDivElement | null>(null);

  const [browserAudit, setBrowserAudit] = useState<BrowserAuditResult | null>(null);
  const [realBrowserAudit, setRealBrowserAudit] = useState<RealBrowserAuditSnapshot | null>(null);
  const [systemEnv, setSystemEnv] = useState<SystemEnv | null>(null);
  const [state, setState] = useState<PersistedState | null>(null);
  const [guardStatus, setGuardStatus] = useState<GuardRuntimeStatus | null>(null);
  const [platformResults, setPlatformResults] = useState<Record<string, PlatformEvalResult>>({});
  const [journal, setJournal] = useState<JournalSummary | null>(null);
  const [crashRecoveryNotice, setCrashRecoveryNotice] = useState<CrashRecoveryNotice | null>(null);
  const [aiDesktopApps, setAiDesktopApps] = useState<AiDesktopApp[]>([]);
  const [managedApps, setManagedApps] = useState<ManagedAppsSnapshot | null>(null);
  const [webhookConfig, setWebhookConfig] = useState<WebhookPublicConfig | null>(null);
  const [autoStart, setAutoStart] = useState<AutoStartStatus | null>(null);
  const [geoLocations, setGeoLocations] = useState<GeoLocationOption[]>([]);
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
      if (s.version) setAppVersion(s.version);
      setConnected(true);
      setSystemEnv(s.systemEnv);
      setState(s.state);
      if (s.guardStatus !== undefined) setGuardStatus(s.guardStatus);
      if (s.platformResults) setPlatformResults(s.platformResults);
      if (s.journal !== undefined) setJournal(s.journal);
      if (s.crashRecoveryNotice !== undefined) setCrashRecoveryNotice(s.crashRecoveryNotice);
      if (s.aiDesktopApps) setAiDesktopApps(s.aiDesktopApps);
      if (s.managedApps !== undefined) setManagedApps(s.managedApps);
      if (s.webhookConfig !== undefined) setWebhookConfig(s.webhookConfig);
      if (s.autoStart !== undefined) setAutoStart(s.autoStart);
      if (s.geoLocations) setGeoLocations(s.geoLocations);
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
      if (res.guardStatus !== undefined) setGuardStatus(res.guardStatus);
      if (res.platformResults) setPlatformResults(res.platformResults);
      if (res.journal !== undefined) setJournal(res.journal);
      if (res.crashRecoveryNotice !== undefined) setCrashRecoveryNotice(res.crashRecoveryNotice);
      if (res.aiDesktopApps) setAiDesktopApps(res.aiDesktopApps);
      if (res.managedApps !== undefined) setManagedApps(res.managedApps);
      if (res.webhookConfig !== undefined) setWebhookConfig(res.webhookConfig);
      if (res.autoStart !== undefined) setAutoStart(res.autoStart);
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
          if (res.guardStatus !== undefined) setGuardStatus(res.guardStatus);
          if (res.platformResults) setPlatformResults(res.platformResults);
          if (res.journal !== undefined) setJournal(res.journal);
          if (res.crashRecoveryNotice !== undefined) setCrashRecoveryNotice(res.crashRecoveryNotice);
          if (res.aiDesktopApps) setAiDesktopApps(res.aiDesktopApps);
          if (res.webhookConfig !== undefined) setWebhookConfig(res.webhookConfig);
          if (res.autoStart !== undefined) setAutoStart(res.autoStart);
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

  const handleEmergencyRestore = async () => {
    try {
      const res = await apiPost<{
        ok: boolean;
        actions: string[];
        errors: string[];
        hostsLock: { locked: boolean; lockedDomains: string[]; path: string };
        firewallRules: Array<{ key?: string; name: string; label: string }>;
        guardStatus?: GuardRuntimeStatus | null;
        journal?: JournalSummary | null;
        systemEnv?: SystemEnv;
        state: PersistedState;
      }>('/api/protection/emergency-restore', { restoreTimezone: true });
      setHostsLock(res.hostsLock);
      setFirewallRules(res.firewallRules);
      if (res.guardStatus !== undefined) setGuardStatus(res.guardStatus);
      if (res.journal !== undefined) setJournal(res.journal);
      if (res.systemEnv) setSystemEnv(res.systemEnv);
      setCrashRecoveryNotice(null);
      setState(res.state);
      notify(res.ok ? res.actions.join('；') || '已完成零残留网络恢复' : res.errors.join('；') || '部分恢复项需要管理员权限');
    } catch (err) {
      notify(err instanceof Error ? err.message : '应急恢复失败');
    }
  };

  const handleEnableFirewallProfiles = async () => {
    try {
      const res = await apiPost<{ ok: boolean; error?: string; systemEnv?: SystemEnv; state?: PersistedState }>(
        '/api/protection/enable-firewall-profiles',
        {}
      );
      if (res.systemEnv) setSystemEnv(res.systemEnv);
      if (res.state) setState(res.state);
      notify(res.ok ? '已一键开启 Windows Defender 防火墙（域/专用/公用）' : res.error || '需要管理员权限');
    } catch (err) {
      notify(err instanceof Error ? err.message : '开启防火墙失败');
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

  const guardMood: 'ok' | 'warn' | 'risk' | 'neutral' = !ambientStatusBg
    ? 'neutral'
    : hostsLock?.locked || exitInfo?.restricted || systemEnv?.firewallProfiles?.anyDisabled || guardStatus?.phase === 'tripped'
      ? 'risk'
      : guardStatus?.phase === 'debouncing' || guardStatus?.phase === 'unverified' || exitInfo?.splitDetected
        ? 'warn'
        : 'ok';

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'obsidian') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', theme);
    window.localStorage.setItem('exitguard.theme', theme);
  }, [theme]);

  useEffect(() => {
    const root = document.documentElement;
    if (guardMood === 'neutral') root.removeAttribute('data-guard-mood');
    else root.setAttribute('data-guard-mood', guardMood);
    window.localStorage.setItem('exitguard.ambientBg', ambientStatusBg ? '1' : '0');
  }, [guardMood, ambientStatusBg]);

  useEffect(() => {
    if (!themeMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (themeMenuRef.current && !themeMenuRef.current.contains(e.target as Node)) {
        setThemeMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [themeMenuOpen]);

  const currentThemeObj = THEME_OPTIONS.find((t) => t.id === theme) || THEME_OPTIONS[0];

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
            <div className="brand-sub">出口卫士 · v{appVersion}</div>
          </div>
        </div>

        <nav className="nav-list">
          <div className="nav-group-label">监控与实况</div>
          <button className={`nav-item ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}>
            <Activity size={16} /> 概览总控
          </button>
          <button className={`nav-item ${tab === 'checks' ? 'active' : ''}`} onClick={() => setTab('checks')}>
            <Radar size={16} /> 检测与负向探测
            {riskBadgeCount > 0 && <span className="nav-badge">{riskBadgeCount}</span>}
          </button>
          <button className={`nav-item ${tab === 'apps' ? 'active' : ''}`} onClick={() => setTab('apps')}>
            <Cpu size={16} /> 防线与进程实况
            {(managedApps?.summary.totalOrphanProcesses || 0) > 0 ? (
              <span className="nav-badge warn" title="检测到孤儿残留进程">
                {managedApps?.summary.totalOrphanProcesses}
              </span>
            ) : (managedApps?.summary.totalIsolatedRules || 0) > 0 ? (
              <span className="nav-dot" title="存在激活的应用隔离规则" />
            ) : null}
          </button>

          <div className="nav-group-label">策略与防护</div>
          <button className={`nav-item ${tab === 'exit' ? 'active' : ''}`} onClick={() => setTab('exit')}>
            <Globe size={16} /> 出口锚定与规则
          </button>
          <button className={`nav-item ${tab === 'protection' ? 'active' : ''}`} onClick={() => setTab('protection')}>
            <Sliders size={16} /> 本机防护与防火墙
          </button>

          <div className="nav-group-label">系统与审计</div>
          <button className={`nav-item ${tab === 'system' ? 'active' : ''}`} onClick={() => setTab('system')}>
            <Bell size={16} /> 系统环境与告警
          </button>
          <button className={`nav-item ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>
            <FileSearch size={16} /> 复盘报告与清洗
          </button>
        </nav>

        <div className="sidebar-footer">
          <button
            type="button"
            className="client-card client-card-btn"
            onClick={() => setTab('apps')}
            title="点击查看全部已安装的桌面应用、CLI 命令行与进程实况"
          >
            <div className="client-card-title">
              <span>本机 AI 应用与 CLI</span>
              <span className="mono">{managedApps ? `${managedApps.summary.installedCount} 已安装` : '探测中'}</span>
            </div>
            <div className="client-row">
              <span>桌面客户端</span>
              <span className="mono" style={{ color: (managedApps?.summary.desktopInstalledCount || 0) > 0 ? 'var(--accent-emerald)' : 'var(--text-muted)' }}>
                {managedApps ? `${managedApps.summary.desktopInstalledCount} 个` : '--'}
              </span>
            </div>
            <div className="client-row">
              <span>CLI 命令行</span>
              <span className="mono" style={{ color: (managedApps?.summary.cliInstalledCount || 0) > 0 ? 'var(--accent-cyan)' : 'var(--text-muted)' }}>
                {managedApps ? `${managedApps.summary.cliInstalledCount} 个` : '--'}
              </span>
            </div>
            <div className="client-row">
              <span>进程 / 孤儿残留</span>
              <span
                className="mono"
                style={{
                  color: (managedApps?.summary.totalOrphanProcesses || 0) > 0 ? 'var(--accent-amber)' : 'var(--text-secondary)'
                }}
              >
                {managedApps
                  ? `${managedApps.summary.totalRunningProcesses} 运行 · ${managedApps.summary.totalOrphanProcesses} 孤儿`
                  : '--'}
              </span>
            </div>
          </button>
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
            <div className="theme-picker-wrap" ref={themeMenuRef}>
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => setThemeMenuOpen((v) => !v)}
                title="切换界面背景主题与状态联动光晕"
              >
                <span className="theme-swatch" style={{ background: currentThemeObj.swatch }} />
                <Palette size={14} />
                {currentThemeObj.label}
              </button>
              {themeMenuOpen && (
                <div className="theme-popover">
                  <div className="theme-popover-title">背景主题配色</div>
                  <div className="theme-grid">
                    {THEME_OPTIONS.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`theme-chip ${theme === opt.id ? 'active' : ''}`}
                        onClick={() => setTheme(opt.id)}
                      >
                        <span className="theme-swatch" style={{ background: opt.swatch }} />
                        <span>{opt.label}</span>
                      </button>
                    ))}
                  </div>
                  <label className="toggle-row" style={{ padding: '8px 10px', fontSize: 12 }}>
                    <span>随状态自动变色（绿/黄/红光晕）</span>
                    <input
                      type="checkbox"
                      checked={ambientStatusBg}
                      onChange={(e) => setAmbientStatusBg(e.target.checked)}
                    />
                  </label>
                </div>
              )}
            </div>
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
              guardStatus={guardStatus}
              crashRecoveryNotice={crashRecoveryNotice}
              hostsLocked={Boolean(hostsLock?.locked)}
              hideIp={hideIp}
              onJumpTab={(t) => setTab(t as TabId)}
              onLaunchBrowser={handleQuickLaunchBrowser}
              onRunScan={runFullScan}
              onEmergencyRestore={handleEmergencyRestore}
              onEnableFirewallProfiles={handleEnableFirewallProfiles}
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
              systemEnv={systemEnv}
              firewallRules={firewallRules}
              hideIp={hideIp}
              onRescanBrowser={rescanBrowser}
              onRunFullScan={runFullScan}
              onJumpProtection={() => setTab('protection')}
              scanning={scanning}
            />
          )}

          {tab === 'apps' && (
            <ManagedAppsTab
              managedApps={managedApps}
              systemEnv={systemEnv}
              onSyncManagedApps={(payload) => {
                setManagedApps(payload.managedApps);
                if (payload.firewallRules) setFirewallRules(payload.firewallRules);
                if (payload.state) setState(payload.state);
                setAiDesktopApps(
                  payload.managedApps.apps
                    .filter((a) => a.kind === 'desktop' && a.installed)
                    .map((a) => ({ id: a.id, platform: a.platform, name: a.name, executablePath: a.executablePath }))
                );
              }}
              notify={notify}
            />
          )}

          {tab === 'exit' && (
            <ExitRulesTab
              exitInfo={exitInfo}
              systemEnv={systemEnv}
              state={state}
              platformResults={platformResults}
              activeProbes={activeProbes}
              browserAudit={browserAudit}
              hideIp={hideIp}
              onRefreshExit={async () => {
                const res = await apiPost<{
                  exitInfo: ExitInfo;
                  drift?: { platformResults?: Record<string, PlatformEvalResult> };
                  hostsLock?: { locked: boolean; lockedDomains: string[]; path: string };
                  firewallRules?: Array<{ key?: string; name: string; label: string }>;
                  state: PersistedState;
                }>('/api/exit/check');
                setExitInfo(res.exitInfo);
                if (res.drift?.platformResults) setPlatformResults(res.drift.platformResults);
                if (res.hostsLock) setHostsLock(res.hostsLock);
                if (res.firewallRules) setFirewallRules(res.firewallRules);
                setState(res.state);
                const ipLabel = hideIp && res.exitInfo.ip ? res.exitInfo.ip.replace(/^(\d+\.\d+)\.\d+\.\d+$/, '$1.*.*') : res.exitInfo.ip;
                notify(res.exitInfo.ok ? `当前出口: ${res.exitInfo.countryCode} · ${ipLabel}` : res.exitInfo.assessment);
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
              state={state}
              hostsLock={hostsLock}
              firewallRules={firewallRules}
              aiDesktopApps={aiDesktopApps}
              browsers={browsers}
              onRefreshSession={async () => {
                await refreshSession();
              }}
              onEnableFirewallProfiles={handleEnableFirewallProfiles}
              onUpdateSettings={updateSettings}
              onJumpTab={(t) => setTab(t as TabId)}
              notify={notify}
            />
          )}

          {tab === 'system' && (
            <SystemAlertsTab
              systemEnv={systemEnv}
              exitInfo={exitInfo}
              state={state}
              journal={journal}
              webhookConfig={webhookConfig}
              autoStart={autoStart}
              geoLocations={geoLocations}
              timezones={timezones}
              backups={backups}
              onRefreshSession={async () => {
                await refreshSession();
              }}
              onEmergencyRestore={handleEmergencyRestore}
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
