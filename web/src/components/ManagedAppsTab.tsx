import React, { useEffect, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Copy,
  Layers,
  Monitor,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Terminal,
  Trash2
} from 'lucide-react';
import { apiGet, apiPost } from '../api';
import type { ManagedAppItem, ManagedAppsSnapshot, PersistedState, SystemEnv } from '../types';

interface Props {
  managedApps: ManagedAppsSnapshot | null;
  systemEnv: SystemEnv | null;
  onSyncManagedApps: (payload: {
    managedApps: ManagedAppsSnapshot;
    firewallRules?: Array<{ key?: string; name: string; label: string }>;
    state?: PersistedState;
  }) => void;
  notify: (msg: string) => void;
}

const BRAND_VISUALS: Record<string, { bg: string; color: string; border: string; badgeText?: string; isCli?: boolean }> = {
  claude: { bg: 'linear-gradient(135deg, #d97757, #c45d3c)', color: '#ffffff', border: 'rgba(217, 119, 87, 0.45)', badgeText: '✳' },
  openai: { bg: 'linear-gradient(135deg, #17191e, #2b303a)', color: '#f8fafc', border: 'rgba(148, 163, 184, 0.35)', badgeText: '◎' },
  codex: { bg: 'linear-gradient(135deg, #1d4ed8, #0f172a)', color: '#e0f2fe', border: 'rgba(59, 130, 246, 0.45)', badgeText: 'CX' },
  antigravity: { bg: 'linear-gradient(135deg, #ecfdf5, #eff6ff)', color: '#0f766e', border: 'rgba(16, 185, 129, 0.4)', badgeText: '▲' },
  deepseek: { bg: 'linear-gradient(135deg, #2563eb, #1e40af)', color: '#ffffff', border: 'rgba(59, 130, 246, 0.45)', badgeText: 'DS' },
  ccswitch: { bg: 'linear-gradient(135deg, #7c3aed, #4f46e5)', color: '#ffffff', border: 'rgba(139, 92, 246, 0.45)', badgeText: 'CC' },
  cursor: { bg: 'linear-gradient(135deg, #111827, #374151)', color: '#f9fafb', border: 'rgba(156, 163, 175, 0.35)', badgeText: 'CR' },
  windsurf: { bg: 'linear-gradient(135deg, #0d9488, #0369a1)', color: '#ffffff', border: 'rgba(20, 184, 166, 0.45)', badgeText: 'WS' },
  'cli-claude': { bg: '#151922', color: '#fb923c', border: 'rgba(251, 146, 60, 0.42)', isCli: true },
  'cli-codex': { bg: '#151922', color: '#34d399', border: 'rgba(52, 211, 153, 0.42)', isCli: true },
  'cli-agy': { bg: '#151922', color: '#38bdf8', border: 'rgba(56, 189, 248, 0.42)', isCli: true },
  'cli-copilot': { bg: '#151922', color: '#a78bfa', border: 'rgba(167, 139, 250, 0.42)', isCli: true },
  'cli-gemini': { bg: '#151922', color: '#22d3ee', border: 'rgba(34, 211, 238, 0.42)', isCli: true }
};

function shortExeName(fullPath: string) {
  if (!fullPath) return '';
  const parts = fullPath.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || fullPath;
}

function formatFirewallRuleBadge(rule: string, app: ManagedAppItem) {
  const isV6 = rule.endsWith('__v6');
  const baseRule = isV6 ? rule.slice(0, -4) : rule;
  const kind = baseRule.startsWith('ExitGuard_App_Physical_Direct_')
    ? '物理防直连'
    : baseRule.startsWith('ExitGuard_App_KillSwitch_')
      ? '硬熔断'
      : baseRule.startsWith('ExitGuard_App_Manual_')
        ? '手动隔离'
        : '规则';
  const companionMatch = baseRule.match(/__c(\d+)$/);
  const targetPath = companionMatch
    ? app.companionExes?.[Number(companionMatch[1]) - 1] || ''
    : app.executablePath || '';
  const exeLabel = shortExeName(targetPath);
  const roleTag = companionMatch ? '' : exeLabel ? ' (主程序)' : '';
  const stackTag = isV6 ? ' IPv6' : '';
  return {
    label: exeLabel ? `${kind}${stackTag} · ${exeLabel}${roleTag}` : rule,
    tooltip: targetPath ? `${rule}\n目标程序: ${targetPath}` : rule
  };
}

function AppIcon({ app }: { app: ManagedAppItem }) {
  const visual = BRAND_VISUALS[app.brand] || {
    bg: '#1e293b',
    color: '#cbd5e1',
    border: 'rgba(148, 163, 184, 0.3)',
    isCli: app.kind === 'cli'
  };

  if (app.brand === 'antigravity') {
    return (
      <div
        className="app-brand-icon"
        style={{ background: visual.bg, borderColor: visual.border }}
        aria-hidden="true"
      >
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none">
          <path d="M5 18.5L11.2 4.8C11.55 4.05 12.45 4.05 12.8 4.8L19 18.5" stroke="#10b981" strokeWidth="2.6" strokeLinecap="round" />
          <path d="M8.4 14.5C10.1 13.1 13.9 13.1 15.6 14.5" stroke="#f59e0b" strokeWidth="2.4" strokeLinecap="round" />
          <circle cx="12" cy="8.5" r="1.6" fill="#3b82f6" />
        </svg>
      </div>
    );
  }

  return (
    <div
      className="app-brand-icon"
      style={{
        background: visual.bg,
        color: visual.color,
        borderColor: visual.border
      }}
      aria-hidden="true"
    >
      {visual.isCli ? (
        <Terminal size={19} strokeWidth={2.2} />
      ) : (
        <span style={{ fontWeight: 800, fontSize: (visual.badgeText?.length || 1) > 1 ? 12 : 17, letterSpacing: '-0.02em' }}>
          {visual.badgeText || app.name.slice(0, 1)}
        </span>
      )}
    </div>
  );
}

export const ManagedAppsTab: React.FC<Props> = ({
  managedApps,
  systemEnv,
  onSyncManagedApps,
  notify
}) => {
  const [kindFilter, setKindFilter] = useState<'all' | 'desktop' | 'cli'>('all');
  const [onlyInstalled, setOnlyInstalled] = useState<boolean>(true);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [refreshing, setRefreshing] = useState(false);
  const [busyKey, setBusyKey] = useState<string>('');
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const [commandPreview, setCommandPreview] = useState('');

  const refreshApps = async (force = false, silent = false) => {
    if (!silent) setRefreshing(true);
    try {
      const res = await apiGet<{
        ok: boolean;
        managedApps: ManagedAppsSnapshot;
        firewallRules: Array<{ key?: string; name: string; label: string }>;
      }>(`/api/apps/status${force ? '?force=1' : ''}`);
      if (res.ok && res.managedApps) {
        onSyncManagedApps({ managedApps: res.managedApps, firewallRules: res.firewallRules });
        if (!silent) {
          notify(`已刷新受管应用实况：检出 ${res.managedApps.summary.installedCount} 个已安装应用/CLI`);
        }
      }
    } catch (err) {
      if (!silent) notify(err instanceof Error ? err.message : '刷新受管应用实况失败');
    } finally {
      if (!silent) setRefreshing(false);
    }
  };

  useEffect(() => {
    refreshApps(false, true);
  }, []);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(() => {
      refreshApps(false, true);
    }, 8000);
    return () => clearInterval(timer);
  }, [autoRefresh]);

  const handleCleanup = async (scope: 'orphans' | 'app' | 'all', app?: ManagedAppItem, orphansOnly = false) => {
    const key = scope === 'app' ? `clean-${app?.id}${orphansOnly ? '-orphan' : ''}` : `clean-${scope}`;
    setBusyKey(key);
    setConfirmClearAll(false);
    try {
      const res = await apiPost<{
        ok: boolean;
        killedCount: number;
        affectedApps?: string[];
        errors?: string[];
        managedApps: ManagedAppsSnapshot;
        firewallRules: Array<{ key?: string; name: string; label: string }>;
        state: PersistedState;
      }>('/api/apps/cleanup', {
        scope,
        appId: app?.id || '',
        orphansOnly
      });
      if (res.managedApps) {
        onSyncManagedApps({
          managedApps: res.managedApps,
          firewallRules: res.firewallRules,
          state: res.state
        });
      }
      if (res.killedCount > 0) {
        notify(`已清理 ${res.killedCount} 个进程（${(res.affectedApps || []).join('、')}）`);
      } else if (res.errors?.length) {
        notify(`清理受阻：${res.errors.join('；')}`);
      } else {
        notify(scope === 'orphans' || orphansOnly ? '当前没有可清理的孤儿残留进程' : '当前没有运行中的目标进程');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '进程清理失败');
    } finally {
      setBusyKey('');
    }
  };

  const handleToggleIsolate = async (app: ManagedAppItem) => {
    const nextBlock = !app.manualBlocked;
    setBusyKey(`iso-${app.id}`);
    setCommandPreview('');
    try {
      const res = await apiPost<{
        ok: boolean;
        error?: string;
        previewCommand?: string;
        managedApps: ManagedAppsSnapshot;
        firewallRules: Array<{ key?: string; name: string; label: string }>;
        state: PersistedState;
      }>('/api/apps/isolate', {
        appId: app.id,
        block: nextBlock
      });
      if (res.managedApps) {
        onSyncManagedApps({
          managedApps: res.managedApps,
          firewallRules: res.firewallRules,
          state: res.state
        });
      }
      if (res.ok) {
        notify(nextBlock ? `已隔离 ${app.name} 出站联网（Windows 防火墙规则已生效）` : `已恢复放行 ${app.name}`);
      } else {
        notify(res.error || '切换隔离状态失败');
        if (res.previewCommand) setCommandPreview(res.previewCommand);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '隔离操作失败');
    } finally {
      setBusyKey('');
    }
  };

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const summary = managedApps?.summary || {
    totalApps: 0,
    installedCount: 0,
    desktopInstalledCount: 0,
    cliInstalledCount: 0,
    runningAppsCount: 0,
    totalRunningProcesses: 0,
    totalOrphanProcesses: 0,
    totalIsolatedRules: 0
  };

  const allApps = managedApps?.apps || [];
  const filteredApps = allApps.filter((a) => {
    if (onlyInstalled && !a.installed) return false;
    if (kindFilter !== 'all' && a.kind !== kindFilter) return false;
    return true;
  });

  const uninstalledCount = allApps.filter((a) => !a.installed).length;

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">防线与进程实况</h1>
          <p className="section-desc">
            自动识别本机已安装的 AI 桌面客户端（含 Microsoft Store / MSIX）与终端 CLI 工具，实时追踪运行进程、孤儿残留与防火墙隔离防线。
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <label className="helper-pill" style={{ cursor: 'pointer', userSelect: 'none' }}>
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              style={{ margin: 0 }}
            />
            <span>每 8 秒自动刷新</span>
          </label>
          <button className="btn btn-primary" disabled={refreshing} onClick={() => refreshApps(true, false)}>
            <RefreshCw size={14} className={refreshing ? 'spin-icon' : ''} />
            {refreshing ? '探测中…' : '刷新实况'}
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">
            <span>已检出桌面应用</span>
            <Monitor size={14} color="var(--accent-cyan)" />
          </div>
          <div className="kpi-value">{summary.desktopInstalledCount}</div>
          <div className="kpi-sub">支持 MSIX 商店版与本地 EXE 识别</div>
        </div>
        <div className="card">
          <div className="kpi-label">
            <span>已检出 CLI 命令行</span>
            <Terminal size={14} color="var(--accent-violet)" />
          </div>
          <div className="kpi-value">{summary.cliInstalledCount}</div>
          <div className="kpi-sub">Claude / Codex / agy / Copilot 等</div>
        </div>
        <div className="card">
          <div className="kpi-label">
            <span>运行进程 / 孤儿残留</span>
            <Layers size={14} color={summary.totalOrphanProcesses > 0 ? 'var(--accent-amber)' : 'var(--accent-emerald)'} />
          </div>
          <div className="kpi-value" style={{ color: summary.totalOrphanProcesses > 0 ? 'var(--accent-amber)' : undefined }}>
            {summary.totalRunningProcesses}
            <span style={{ fontSize: 15, fontWeight: 600, marginLeft: 8, color: summary.totalOrphanProcesses > 0 ? 'var(--accent-amber)' : 'var(--text-muted)' }}>
              / {summary.totalOrphanProcesses} 孤儿
            </span>
          </div>
          <div className="kpi-sub">活跃受管应用 {summary.runningAppsCount} 个</div>
        </div>
        <div className="card">
          <div className="kpi-label">
            <span>应用防火墙隔离规则</span>
            <Shield size={14} color={summary.totalIsolatedRules > 0 ? 'var(--accent-crimson)' : 'var(--accent-emerald)'} />
          </div>
          <div className="kpi-value">{summary.totalIsolatedRules}</div>
          <div className="kpi-sub">
            {systemEnv?.isAdmin ? '管理员就绪，可即时单应用隔离' : '单应用防火墙隔离需管理员权限'}
          </div>
        </div>
      </div>

      {commandPreview && (
        <div className="card" style={{ marginBottom: 16, borderColor: 'rgba(245, 158, 11, 0.4)' }}>
          <div className="card-header">
            <h3 className="card-title" style={{ color: 'var(--pill-warn-text)' }}>单应用防火墙命令预览（需管理员终端执行）</h3>
            <button
              className="btn btn-sm"
              onClick={async () => {
                await navigator.clipboard.writeText(commandPreview);
                notify('已复制防火墙命令');
              }}
            >
              <Copy size={13} /> 复制
            </button>
          </div>
          <div className="code-block">{commandPreview}</div>
        </div>
      )}

      {/* Main Managed Apps Board (inspired by ClaudeGuard Defense & Process Live View) */}
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        <div className="apps-board-header">
          <div className="apps-board-title-wrap">
            <h2 className="card-title" style={{ fontSize: 16 }}>
              受管应用防线与进程实况
            </h2>
            <span className="apps-board-meta mono">
              当前隔离规则 {summary.totalIsolatedRules} 条 · 孤儿残留{' '}
              <strong style={{ color: summary.totalOrphanProcesses > 0 ? 'var(--accent-amber)' : 'inherit' }}>
                {summary.totalOrphanProcesses}
              </strong>{' '}
              个
            </span>
          </div>

          <div className="apps-board-actions">
            <button
              className="btn btn-sm"
              disabled={Boolean(busyKey) || summary.totalOrphanProcesses === 0}
              onClick={() => handleCleanup('orphans')}
              title="仅清理父进程已退出的孤儿残留子进程，不干扰正常运行的窗口与终端"
            >
              一键清孤儿{summary.totalOrphanProcesses > 0 ? ` (${summary.totalOrphanProcesses})` : ''}
            </button>

            {confirmClearAll ? (
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <button
                  className="btn btn-sm btn-solid-danger"
                  disabled={Boolean(busyKey)}
                  onClick={() => handleCleanup('all')}
                >
                  确认全清 ({summary.totalRunningProcesses})
                </button>
                <button className="btn btn-sm btn-ghost" onClick={() => setConfirmClearAll(false)}>
                  取消
                </button>
              </div>
            ) : (
              <button
                className="btn btn-sm btn-solid-danger"
                disabled={Boolean(busyKey) || summary.totalRunningProcesses === 0}
                onClick={() => setConfirmClearAll(true)}
                title="终止全部已匹配到的受管桌面应用与 CLI 进程（绝不触碰浏览器与 ExitGuard 自身）"
              >
                全清受管进程
              </button>
            )}
          </div>
        </div>

        {/* Filter Toolbar */}
        <div className="apps-filter-bar">
          <div className="platform-pills">
            {([
              ['all', `全部 (${onlyInstalled ? summary.installedCount : summary.totalApps})`],
              ['desktop', `桌面应用 (${allApps.filter((a) => a.kind === 'desktop' && (!onlyInstalled || a.installed)).length})`],
              ['cli', `CLI 命令行 (${allApps.filter((a) => a.kind === 'cli' && (!onlyInstalled || a.installed)).length})`]
            ] as const).map(([id, label]) => (
              <button
                key={id}
                className={`platform-pill ${kindFilter === id ? 'active' : ''}`}
                onClick={() => setKindFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5, color: 'var(--text-secondary)', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={!onlyInstalled}
                onChange={(e) => setOnlyInstalled(!e.target.checked)}
              />
              <span>显示未安装项 ({uninstalledCount})</span>
            </label>
            {managedApps?.scannedAt && (
              <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                更新于 {new Date(managedApps.scannedAt).toLocaleTimeString()}
              </span>
            )}
          </div>
        </div>

        {/* App Rows */}
        <div className="apps-list">
          {filteredApps.length === 0 ? (
            <div style={{ padding: '32px 20px', textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
              当前筛选条件下暂无受管应用。可勾选「显示未安装项」查看全部支持的桌面客户端与 CLI 工具。
            </div>
          ) : (
            filteredApps.map((app) => {
              const expanded = Boolean(expandedIds[app.id]);
              const hasOrphan = app.orphanCount > 0;
              const isIsolated = app.defenseStatus === 'isolated';
              const isAntiDirect = app.defenseStatus === 'anti_direct';

              return (
                <div key={app.id} className={`managed-app-item ${expanded ? 'expanded' : ''}`}>
                  <div className="managed-app-row">
                    <button
                      type="button"
                      className="managed-app-main"
                      onClick={() => toggleExpand(app.id)}
                      title="点击展开可执行路径、活跃 PID 与防火墙规则详情"
                    >
                      <AppIcon app={app} />
                      <div className="managed-app-info">
                        <div className="managed-app-title-line">
                          <span className="managed-app-name">{app.name}</span>
                          <span className={`app-install-tag ${app.installed ? 'installed' : ''}`}>
                            {app.installed ? '已安装' : '未安装'}
                          </span>
                          <span className="app-kind-tag">{app.kind === 'cli' ? 'CLI' : '桌面端'}</span>
                          {app.installSource && app.installed && (
                            <span className="app-source-tag mono">{app.installSource}</span>
                          )}
                        </div>
                        <div className={`managed-app-stats mono ${hasOrphan ? 'has-orphan' : ''}`}>
                          <span>运行进程 {app.runningCount}</span>
                          {hasOrphan && (
                            <>
                              <span className="stat-dot">·</span>
                              <span className="orphan-highlight">孤儿残留 {app.orphanCount}</span>
                            </>
                          )}
                          <span className="stat-dot">·</span>
                          <span>防火墙隔离规则 {app.firewallRuleCount} 条</span>
                        </div>
                      </div>
                      <span className="managed-app-chevron">
                        {expanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                      </span>
                    </button>

                    <div className="managed-app-right">
                      <span
                        className={`defense-status-pill ${
                          isIsolated ? 'isolated' : isAntiDirect ? 'anti-direct' : 'allowed'
                        }`}
                      >
                        <span className="defense-dot" />
                        {isIsolated ? '已隔离阻断' : isAntiDirect ? '物理防直连' : '正常放行'}
                      </span>

                      {app.firewallSupported ? (
                        <button
                          className={`btn btn-sm ${app.manualBlocked ? 'btn-amber' : 'btn-ghost'}`}
                          disabled={Boolean(busyKey)}
                          onClick={() => handleToggleIsolate(app)}
                          title={
                            app.manualBlocked
                              ? '解除该应用的手动防火墙出站阻断'
                              : '通过 Windows 防火墙阻断该应用出站（可随时一键放行）'
                          }
                        >
                          {app.manualBlocked ? <ShieldCheck size={13} /> : <ShieldOff size={13} />}
                          {app.manualBlocked ? '放行' : '隔离'}
                        </button>
                      ) : app.installed ? (
                        <span
                          className="mono"
                          style={{ fontSize: 11, color: 'var(--text-muted)', padding: '0 4px' }}
                          title="该 CLI 通过共用 node.exe 运行，为避免误伤其他 Node 服务，由域名/hosts 与全局防直连规则守护"
                        >
                          域名守护
                        </span>
                      ) : null}

                      {hasOrphan && app.runningCount > app.orphanCount && (
                        <button
                          className="btn btn-sm btn-amber"
                          disabled={Boolean(busyKey)}
                          onClick={() => handleCleanup('app', app, true)}
                          title="仅清理该应用的孤儿残留进程"
                        >
                          清孤儿
                        </button>
                      )}

                      <button
                        className="btn btn-sm"
                        disabled={Boolean(busyKey) || app.runningCount === 0}
                        onClick={() => handleCleanup('app', app, false)}
                        title={app.runningCount > 0 ? `终止 ${app.name} 的全部 ${app.runningCount} 个进程` : '当前无运行进程'}
                      >
                        <Trash2 size={12.5} />
                        清理
                      </button>
                    </div>
                  </div>

                  {expanded && (
                    <div className="managed-app-drawer">
                      <div className="managed-drawer-grid">
                        <div>
                          <div className="drawer-label">程序 / CLI 路径</div>
                          <div className="mono drawer-value">
                            {app.executablePath || '未检测到安装路径'}
                          </div>
                        </div>
                        <div>
                          <div className="drawer-label">配置目录</div>
                          <div className="mono drawer-value">
                            {app.configDir
                              ? `${app.configDir} (${app.configDirExists ? '已存在' : '未创建'})`
                              : '--'}
                          </div>
                        </div>
                      </div>

                      {app.companionExes && app.companionExes.length > 0 && (
                        <div style={{ marginTop: 10 }}>
                          <div className="drawer-label">纳管伴生联网引擎 ({app.companionExes.length})</div>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 3, marginTop: 4 }}>
                            {app.companionExes.map((exe) => (
                              <div key={exe} className="mono drawer-value" style={{ fontSize: 11.5 }}>
                                {exe}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {app.firewallRules.length > 0 && (
                        <div style={{ marginTop: 10 }}>
                          <div className="drawer-label">
                            关联防火墙规则（每个独立 .exe 需单独绑定一条 Windows 防火墙规则）
                          </div>
                          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                            {app.firewallRules.map((rule) => {
                              const formatted = formatFirewallRuleBadge(rule, app);
                              return (
                                <span key={rule} className="pill pill-warn mono" title={formatted.tooltip}>
                                  <ShieldAlert size={11} /> {formatted.label}
                                </span>
                              );
                            })}
                          </div>
                        </div>
                      )}

                      <div style={{ marginTop: 10 }}>
                        <div className="drawer-label">活跃进程明细 ({app.processes.length})</div>
                        {app.processes.length === 0 ? (
                          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                            当前未运行任何匹配进程。
                          </div>
                        ) : (
                          <div className="proc-mini-list">
                            {app.processes.map((proc) => (
                              <div key={proc.pid} className={`proc-mini-row ${proc.isOrphan ? 'orphan' : ''}`}>
                                <span className="mono" style={{ fontWeight: 600 }}>
                                  PID {proc.pid}
                                </span>
                                <span className="mono" style={{ color: 'var(--text-muted)' }}>
                                  PPID {proc.ppid || '--'}
                                </span>
                                <span className="mono">{proc.name}</span>
                                {proc.isOrphan ? (
                                  <span className="pill pill-warn">孤儿残留 · {proc.orphanReason}</span>
                                ) : (
                                  <span className="pill pill-ok">{proc.hasWindow ? '主窗口活跃' : '正常后台'}</span>
                                )}
                                {proc.commandPreview && (
                                  <span className="mono proc-cmd-preview" title={proc.commandPreview}>
                                    {proc.commandPreview}
                                  </span>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
