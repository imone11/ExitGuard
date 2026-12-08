import React, { useState } from 'react';
import { Clock, Copy, Globe, Lock, RotateCcw, Shield, ShieldCheck, Unlock } from 'lucide-react';
import { apiPost } from '../api';
import type { ExitInfo, PersistedState, SystemEnv } from '../types';

interface BrowserOption {
  id: string;
  name: string;
  executablePath: string;
}

interface BackupSummary {
  id: string;
  label: string;
  createdAt: string | null;
  hasHosts: boolean;
  originalTimezone: string | null;
}

interface Props {
  systemEnv: SystemEnv | null;
  exitInfo: ExitInfo | null;
  state: PersistedState | null;
  hostsLock: { locked: boolean; lockedDomains: string[]; path: string } | null;
  firewallRules: Array<{ key?: string; name: string; label: string }>;
  browsers: BrowserOption[];
  timezones: Array<{ id: string; label: string }>;
  backups: BackupSummary[];
  onRefreshSession: () => Promise<void>;
  onUpdateSettings: (patch: Partial<PersistedState['settings']>) => Promise<void>;
  notify: (msg: string) => void;
}

export const ProtectionTab: React.FC<Props> = ({
  systemEnv,
  exitInfo,
  state,
  hostsLock,
  firewallRules,
  browsers,
  timezones,
  backups,
  onRefreshSession,
  onUpdateSettings,
  notify
}) => {
  const [selectedBrowser, setSelectedBrowser] = useState(browsers[0]?.id || 'auto');
  const [browserLang, setBrowserLang] = useState('en-US');
  const [selectedTz, setSelectedTz] = useState(exitInfo?.suggestedWindowsTz || 'Pacific Standard Time');
  const [commandPreview, setCommandPreview] = useState<string>('');
  const [busy, setBusy] = useState(false);

  const handleLaunchBrowser = async () => {
    setBusy(true);
    try {
      const res = await apiPost<{ ok: boolean; browser?: { name: string }; error?: string }>('/api/protection/browser', {
        browserId: selectedBrowser,
        lang: browserLang,
        platforms: state?.settings.platforms || ['claude']
      });
      if (res.ok) {
        notify(`已启动受管隔离浏览器: ${res.browser?.name || selectedBrowser}`);
        await onRefreshSession();
      } else {
        notify(res.error || '启动失败');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '启动失败');
    } finally {
      setBusy(false);
    }
  };

  const handleFirewall = async (enable: boolean) => {
    setBusy(true);
    setCommandPreview('');
    try {
      const res = await apiPost<{ ok: boolean; error?: string; previewCommands?: string[]; applied?: Array<{ label: string }> }>('/api/protection/firewall', {
        enable,
        quic: state?.settings.firewallQuic ?? true,
        ipv6: state?.settings.firewallIpv6 ?? false,
        udpLeak: state?.settings.firewallUdpLeak ?? true,
        physicalAntiDirect: state?.settings.firewallPhysicalAntiDirect ?? true
      });
      if (res.ok) {
        notify(enable ? `防火墙规则已生效 (${res.applied?.length || 0} 条)` : '已清理 ExitGuard 托管防火墙规则');
      } else {
        notify(res.error || '执行需要管理员权限');
        if (res.previewCommands?.length) {
          setCommandPreview(res.previewCommands.join('\n'));
        }
      }
      await onRefreshSession();
    } catch (err) {
      notify(err instanceof Error ? err.message : '防火墙操作失败');
    } finally {
      setBusy(false);
    }
  };

  const handleHostsLock = async (enable: boolean) => {
    setBusy(true);
    setCommandPreview('');
    try {
      const res = await apiPost<{ ok: boolean; error?: string; previewBlock?: string; killSwitchApplied?: boolean; blockedIps?: { v4: string[]; v6: string[] } }>('/api/protection/hosts-lock', { enable });
      if (res.ok) {
        const ipCount = (res.blockedIps?.v4?.length || 0) + (res.blockedIps?.v6?.length || 0);
        notify(
          enable
            ? `防误连硬熔断已合闸${res.killSwitchApplied ? `（防火墙同步掐断 ${ipCount} 个活动目标 IP）` : ''}`
            : '已解除防误连锁定并清理熔断防火墙规则'
        );
      } else {
        notify(res.error || '操作 hosts 需要管理员权限');
        if (res.previewBlock) setCommandPreview(res.previewBlock);
      }
      await onRefreshSession();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'hosts 操作失败');
    } finally {
      setBusy(false);
    }
  };

  const handleTimezone = async (restore: boolean) => {
    setBusy(true);
    setCommandPreview('');
    try {
      const res = await apiPost<{ ok: boolean; error?: string; previewCommand?: string; current?: string; restored?: string }>(
        '/api/protection/timezone',
        restore ? { restore: true } : { timezoneId: selectedTz }
      );
      if (res.ok) {
        notify(restore ? `系统时区已回滚为 ${res.restored}` : `系统时区已对齐为 ${res.current}（可随时回滚）`);
      } else {
        notify(res.error || '修改时区需要管理员权限');
        if (res.previewCommand) setCommandPreview(res.previewCommand);
      }
      await onRefreshSession();
    } catch (err) {
      notify(err instanceof Error ? err.message : '时区操作失败');
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreBackup = async (backupId: string) => {
    setBusy(true);
    try {
      const res = await apiPost<{ ok: boolean; error?: string; actions?: string[] }>('/api/backups/restore', { backupId });
      if (res.ok) {
        notify(`已恢复备份: ${res.actions?.join('；') || backupId}`);
      } else {
        notify(res.error || '恢复失败');
      }
      await onRefreshSession();
    } catch (err) {
      notify(err instanceof Error ? err.message : '恢复失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">本机防护、受管隔离浏览器与可回滚修复</h1>
          <p className="section-desc">
            全部系统修改均使用固定白名单动作，并在执行前自动保存快照备份；非管理员运行时提供可核验命令预览。
          </p>
        </div>
        <span className={`pill ${systemEnv?.isAdmin ? 'pill-ok' : 'pill-warn'}`}>
          {systemEnv?.isAdmin ? '当前权限：管理员 (可直接写防火墙/hosts/时区)' : '当前权限：标准用户 (受管浏览器可用；系统级修改需管理员启动)'}
        </span>
      </div>

      {!systemEnv?.isAdmin && (
        <div className="notice-bar warn">
          <div>
            <strong>提示：</strong>受管隔离浏览器可直接启动。如需一键写入 Windows 防火墙规则、hosts 防误连锁定或系统时区，请以管理员身份运行本桌面应用。
          </div>
          {(window as Window & { envguardDesktop?: { relaunchAsAdmin?: () => Promise<void> } }).envguardDesktop?.relaunchAsAdmin && (
            <button
              className="btn btn-sm btn-amber"
              onClick={() => (window as Window & { envguardDesktop?: { relaunchAsAdmin?: () => Promise<void> } }).envguardDesktop?.relaunchAsAdmin?.()}
            >
              一键以管理员身份重启
            </button>
          )}
        </div>
      )}

      {commandPreview && (
        <div className="card" style={{ marginBottom: 16, borderColor: 'rgba(245, 158, 11, 0.4)' }}>
          <div className="card-header">
            <h3 className="card-title" style={{ color: '#fde68a' }}>管理员命令 / 配置预览（可复制手动核验执行）</h3>
            <button
              className="btn btn-sm"
              onClick={async () => {
                await navigator.clipboard.writeText(commandPreview);
                notify('已复制命令预览');
              }}
            >
              <Copy size={13} /> 复制
            </button>
          </div>
          <div className="code-block">{commandPreview}</div>
        </div>
      )}

      <div className="grid-2">
        {/* Managed Browser */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Globe size={16} color="var(--accent-cyan)" /> 受管隔离浏览器启动器
            </h2>
            <span className="pill pill-ok">免管理员</span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0 }}>
            使用独立用户资料目录 (<code>.data/managed-browser-profile</code>)，自动注入 <code>--disable-quic</code>、<code>--force-webrtc-ip-handling-policy=disable_non_proxied_udp</code> 与指定语言，不干扰日常浏览器。
          </p>
          <div style={{ display: 'flex', gap: 10, marginBottom: 12, flexWrap: 'wrap' }}>
            <select className="select" value={selectedBrowser} onChange={(e) => setSelectedBrowser(e.target.value)}>
              <option value="auto">自动选择 ({browsers[0]?.name || '未检测到'})</option>
              {browsers.map((b) => (
                <option key={b.id} value={b.id}>{b.name}</option>
              ))}
            </select>
            <select className="select" value={browserLang} onChange={(e) => setBrowserLang(e.target.value)}>
              <option value="en-US">语言: en-US (推荐)</option>
              <option value="en-GB">语言: en-GB</option>
              <option value="ja-JP">语言: ja-JP</option>
            </select>
          </div>
          <button className="btn btn-primary" disabled={busy || browsers.length === 0} onClick={handleLaunchBrowser}>
            <Globe size={14} /> 启动隔离浏览器并打开已选 AI 平台
          </button>
        </div>

        {/* Windows Firewall */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Shield size={16} color="var(--accent-emerald)" /> Windows 防火墙底层漏流阻断
            </h2>
            <span className={`pill ${firewallRules.length > 0 ? 'pill-ok' : 'pill-info'}`}>
              当前生效 {firewallRules.length} 条
            </span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 12 }}>
            <label className="toggle-row" style={{ borderColor: 'rgba(16, 185, 129, 0.35)' }}>
              <span>
                <strong>随软件运行自动生效，退出自动清除</strong>（管理员启动时自动阻断所选规则，关闭软件即还原）
              </span>
              <input
                type="checkbox"
                checked={state?.settings.autoSessionGuard ?? true}
                onChange={(e) => onUpdateSettings({ autoSessionGuard: e.target.checked })}
              />
            </label>
            <label className="toggle-row">
              <span>阻断 QUIC (UDP 443 出站) — 强制桌面端/浏览器回落 TCP 443 走代理</span>
              <input
                type="checkbox"
                checked={state?.settings.firewallQuic ?? true}
                onChange={(e) => onUpdateSettings({ firewallQuic: e.target.checked })}
              />
            </label>
            <label className="toggle-row">
              <span>阻断 STUN / WebRTC UDP 出站 (3478, 3479, 5349, 19302-19309) — 堵死桌面端物理网卡 IP 泄露（不影响 DNS）</span>
              <input
                type="checkbox"
                checked={state?.settings.firewallUdpLeak ?? true}
                onChange={(e) => onUpdateSettings({ firewallUdpLeak: e.target.checked })}
              />
            </label>
            <label className="toggle-row">
              <span>0ms 物理网卡防直连 AI — 禁止物理 Wi-Fi/以太网绕过 TUN 直连 Claude/OpenAI/Gemini（不影响国内网站）</span>
              <input
                type="checkbox"
                checked={state?.settings.firewallPhysicalAntiDirect ?? true}
                onChange={(e) => onUpdateSettings({ firewallPhysicalAntiDirect: e.target.checked })}
              />
            </label>
            <label className="toggle-row">
              <span>阻断公网 IPv6 (2000::/3 出站) — 防止 IPv6 直连暴露</span>
              <input
                type="checkbox"
                checked={state?.settings.firewallIpv6 ?? false}
                onChange={(e) => onUpdateSettings({ firewallIpv6: e.target.checked })}
              />
            </label>
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <button className="btn btn-primary" disabled={busy} onClick={() => handleFirewall(true)}>
              <ShieldCheck size={14} /> 应用托管防火墙规则
            </button>
            <button className="btn btn-danger" disabled={busy} onClick={() => handleFirewall(false)}>
              清理全部托管规则
            </button>
          </div>
        </div>

        {/* Anti-Misconnect Hosts Lock */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              {hostsLock?.locked ? <Lock size={16} color="var(--accent-amber)" /> : <Unlock size={16} color="var(--accent-emerald)" />} 防误连 hosts 锁定
            </h2>
            <span className={`pill ${hostsLock?.locked ? 'pill-warn' : 'pill-ok'}`}>
              {hostsLock?.locked ? `已锁定 ${hostsLock.lockedDomains.length} 域名` : '未锁定 (放行)'}
            </span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0 }}>
            合闸时同步写入 <code>hosts</code> 阻断块、执行 <code>ipconfig /flushdns</code> 并通过 Windows 防火墙封锁目标 AI 活动 IP 以瞬间切断已有长连接（不重启浏览器、不删除历史记录或 Cookie）；解除时一键全部清理。
          </p>
          <label className="toggle-row" style={{ marginBottom: 12 }}>
            <span>关闭防护或退出后自动保持防误连锁定</span>
            <input
              type="checkbox"
              checked={state?.settings.keepLockOnExit ?? false}
              onChange={(e) => onUpdateSettings({ keepLockOnExit: e.target.checked })}
            />
          </label>
          <div style={{ display: 'flex', gap: 10 }}>
            <button className="btn btn-amber" disabled={busy} onClick={() => handleHostsLock(true)}>
              <Lock size={14} /> 合闸锁定
            </button>
            <button className="btn" disabled={busy} onClick={() => handleHostsLock(false)}>
              <Unlock size={14} /> 解除锁定
            </button>
          </div>
        </div>

        {/* Reversible Timezone Alignment */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Clock size={16} color="var(--accent-violet)" /> 可回滚系统时区对齐
            </h2>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
              当前: {systemEnv?.windowsTimezone || systemEnv?.ianaTimezone || '--'}
            </span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0 }}>
            根据当前出口地区建议匹配时区：{exitInfo?.suggestedWindowsTz ? <strong className="mono">{exitInfo.suggestedWindowsTz}</strong> : '请先检测出口'}。修改前会保存原时区并支持一键恢复。
          </p>
          <div style={{ display: 'flex', gap: 10, marginBottom: 12, flexWrap: 'wrap' }}>
            <select className="select" style={{ flex: 1, minWidth: 220 }} value={selectedTz} onChange={(e) => setSelectedTz(e.target.value)}>
              {timezones.map((tz) => (
                <option key={tz.id} value={tz.id}>{tz.label}</option>
              ))}
            </select>
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <button className="btn btn-primary" disabled={busy} onClick={() => handleTimezone(false)}>
              应用所选时区
            </button>
            <button
              className="btn"
              disabled={busy || !state?.protection.originalTimezone}
              onClick={() => handleTimezone(true)}
            >
              <RotateCcw size={14} /> 回滚原始时区 {state?.protection.originalTimezone ? `(${state.protection.originalTimezone})` : ''}
            </button>
          </div>
        </div>
      </div>

      {/* Backups & Rollback Ledger */}
      <div className="card">
        <div className="card-header">
          <h2 className="card-title">
            <RotateCcw size={16} color="var(--accent-cyan)" /> 本地配置快照备份与回滚台账
          </h2>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>存储目录: .data/backups/</span>
        </div>
        {backups.length === 0 ? (
          <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>尚未生成系统修改备份。每次修改 hosts 或系统时区前都会自动写入快照。</div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>备份 ID</th>
                <th>类型</th>
                <th>时间</th>
                <th>包含内容</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {backups.map((b) => (
                <tr key={b.id}>
                  <td className="mono">{b.id}</td>
                  <td>{b.label}</td>
                  <td className="mono">{b.createdAt ? new Date(b.createdAt).toLocaleString() : '--'}</td>
                  <td>
                    {b.hasHosts && <span className="pill pill-info" style={{ marginRight: 6 }}>hosts</span>}
                    {b.originalTimezone && <span className="pill pill-violet">TZ: {b.originalTimezone}</span>}
                  </td>
                  <td>
                    <button className="btn btn-sm" disabled={busy} onClick={() => handleRestoreBackup(b.id)}>
                      回滚此快照
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
