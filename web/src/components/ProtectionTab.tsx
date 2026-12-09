import React, { useState } from 'react';
import { ArrowRight, Copy, Globe, Lock, Shield, ShieldCheck, Unlock } from 'lucide-react';
import { apiPost } from '../api';
import type { AiDesktopApp, PersistedState, SystemEnv } from '../types';

interface BrowserOption {
  id: string;
  name: string;
  executablePath: string;
}

interface Props {
  systemEnv: SystemEnv | null;
  state: PersistedState | null;
  hostsLock: { locked: boolean; lockedDomains: string[]; path: string } | null;
  firewallRules: Array<{ key?: string; name: string; label: string }>;
  aiDesktopApps: AiDesktopApp[];
  browsers: BrowserOption[];
  onRefreshSession: () => Promise<void>;
  onEnableFirewallProfiles: () => Promise<void>;
  onUpdateSettings: (patch: Partial<PersistedState['settings']>) => Promise<void>;
  onJumpTab: (tab: string) => void;
  notify: (msg: string) => void;
}

export const ProtectionTab: React.FC<Props> = ({
  systemEnv,
  state,
  hostsLock,
  firewallRules,
  aiDesktopApps,
  browsers,
  onRefreshSession,
  onEnableFirewallProfiles,
  onUpdateSettings,
  onJumpTab,
  notify
}) => {
  const [selectedBrowser, setSelectedBrowser] = useState(browsers[0]?.id || 'auto');
  const [browserLang, setBrowserLang] = useState('en-US');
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
        physicalAntiDirect: state?.settings.firewallPhysicalAntiDirect ?? true,
        perAppBlock: state?.settings.firewallPerAppBlock ?? true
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

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">本机防护与防火墙</h1>
          <p className="section-desc">
            专注底层防漏流防火墙、防误连 hosts 硬熔断与受管隔离浏览器；全部系统修改均自动保存备份并支持零残留回滚。
          </p>
        </div>
        <span className={`pill ${systemEnv?.isAdmin ? 'pill-ok' : 'pill-warn'}`}>
          {systemEnv?.isAdmin ? '当前权限：管理员 (可直接写防火墙/hosts)' : '当前权限：标准用户 (受管浏览器可用；防火墙/hosts 需管理员)'}
        </span>
      </div>

      {!systemEnv?.isAdmin && (
        <div className="notice-bar warn">
          <div>
            <strong>提示：</strong>受管隔离浏览器可直接启动。如需一键写入 Windows 防火墙规则或 hosts 防误连锁定，请以管理员身份运行本桌面应用。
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
            <h3 className="card-title" style={{ color: 'var(--pill-warn-text)' }}>管理员命令 / 配置预览（可复制手动核验执行）</h3>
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

      {/* Windows Firewall (Full Width for Comfortable Reading) */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header">
          <h2 className="card-title">
            <Shield size={16} color="var(--accent-emerald)" /> Windows 防火墙底层漏流阻断
          </h2>
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            {systemEnv?.firewallProfiles?.checked && (
              <span className={`pill ${systemEnv.firewallProfiles.anyDisabled ? 'pill-risk' : 'pill-ok'}`}>
                {systemEnv.firewallProfiles.anyDisabled ? '系统防火墙有关闭项' : '系统防火墙已启用'}
              </span>
            )}
            <span className={`pill ${firewallRules.length > 0 ? 'pill-ok' : 'pill-info'}`}>
              当前生效 {firewallRules.length} 条
            </span>
          </div>
        </div>
        {systemEnv?.firewallProfiles?.anyDisabled && (
          <div className="notice-bar risk" style={{ marginBottom: 10 }}>
            <span>{systemEnv.firewallProfiles.summary}</span>
            <button className="btn btn-sm btn-danger" disabled={busy} onClick={onEnableFirewallProfiles}>
              开启防火墙
            </button>
          </div>
        )}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 14 }}>
          <label className="toggle-row" style={{ borderColor: 'rgba(16, 185, 129, 0.35)' }}>
            <span>
              <strong>打开软件自动开启环境防护</strong>（无需手动点击「启动环境防护」，启动即自动启用防火墙与会话守护）
            </span>
            <input
              type="checkbox"
              checked={state?.settings.autoSessionGuard ?? true}
              onChange={(e) => onUpdateSettings({ autoSessionGuard: e.target.checked })}
            />
          </label>
          <label className="toggle-row" style={{ borderColor: 'rgba(16, 185, 129, 0.35)' }}>
            <span>
              <strong>退出/重启保持物理防直连常驻（开机 0 秒防裸连）</strong>（退出或重启电脑时不撤除物理网卡与 Per-App 防直连规则，彻底堵死开机代理未就绪前 Claude / cowork-svc 抢跑裸连；不影响国内网站与代理 TUN，可随时点「关闭防护并回滚」或「清理全部托管规则」彻底清除）
            </span>
            <input
              type="checkbox"
              checked={state?.settings.persistAntiDirectOnExit ?? true}
              onChange={(e) => onUpdateSettings({ persistAntiDirectOnExit: e.target.checked })}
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
            <span>0ms 物理网卡防直连 AI（支持 FakeIP/DoH 解析）— 禁止物理 Wi-Fi/以太网绕过 TUN 直连 AI 站点</span>
            <input
              type="checkbox"
              checked={state?.settings.firewallPhysicalAntiDirect ?? true}
              onChange={(e) => onUpdateSettings({ firewallPhysicalAntiDirect: e.target.checked })}
            />
          </label>
          <label className="toggle-row">
            <span>
              Per-App 独立程序防直连与隔离（含已检出 {aiDesktopApps.length} 个桌面端及 agy.exe 等原生 CLI，绝不误伤浏览器与共用 Node 终端）
            </span>
            <input
              type="checkbox"
              checked={state?.settings.firewallPerAppBlock ?? true}
              onChange={(e) => onUpdateSettings({ firewallPerAppBlock: e.target.checked })}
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
          <label className="toggle-row">
            <span>Windows 原生桌面 Toast 告警通知（漂移 / TUN 掉线 / 熔断 / 自动恢复即时提醒，内容脱敏）</span>
            <input
              type="checkbox"
              checked={state?.settings.desktopNotifications ?? true}
              onChange={(e) => onUpdateSettings({ desktopNotifications: e.target.checked })}
            />
          </label>
        </div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <button className="btn btn-primary" disabled={busy} onClick={() => handleFirewall(true)}>
            <ShieldCheck size={14} /> 应用托管防火墙规则
          </button>
          <button className="btn btn-danger" disabled={busy} onClick={() => handleFirewall(false)}>
            清理全部托管规则
          </button>
          <button className="btn btn-ghost btn-sm" style={{ marginLeft: 'auto' }} onClick={() => onJumpTab('apps')}>
            前往「防线与进程实况」按应用单独隔离/清理 <ArrowRight size={13} />
          </button>
        </div>
      </div>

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
            合闸时同步写入 <code>hosts</code> 阻断块、执行 <code>ipconfig /flushdns</code> 并通过 Windows 防火墙封锁目标 AI 活动 IP 以瞬间切断已有长连接；解除时一键全部清理。
          </p>
          <label className="toggle-row" style={{ marginBottom: 8 }}>
            <span>关闭防护或退出后自动保持防误连锁定</span>
            <input
              type="checkbox"
              checked={state?.settings.keepLockOnExit ?? false}
              onChange={(e) => onUpdateSettings({ keepLockOnExit: e.target.checked })}
            />
          </label>
          <label className="toggle-row" style={{ marginBottom: 12 }}>
            <span>硬熔断时同步终止受管 AI 桌面 GUI 进程（仅限白名单桌面端，绝不杀浏览器与终端）</span>
            <input
              type="checkbox"
              checked={state?.settings.killGuiAppsOnTrip ?? false}
              onChange={(e) => onUpdateSettings({ killGuiAppsOnTrip: e.target.checked })}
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
      </div>

      {/* Quick cross-link notice to the extracted System & Alerts module */}
      <div className="notice-bar" style={{ marginTop: 4 }}>
        <span>时区对齐、Windows 地区与定位隐私、免 UAC 开机自启、Webhook 告警推送及快照回滚已独立至「系统环境与告警」模块。</span>
        <button className="btn btn-sm" onClick={() => onJumpTab('system')}>
          前往系统环境与告警 <ArrowRight size={13} />
        </button>
      </div>
    </div>
  );
};
