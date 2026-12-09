import React, { useEffect, useState } from 'react';
import { Bell, Clock, Copy, MapPin, Power, RotateCcw, ShieldCheck } from 'lucide-react';
import { apiPost } from '../api';
import type { AutoStartStatus, ExitInfo, GeoLocationOption, JournalSummary, PersistedState, SystemEnv, WebhookPublicConfig } from '../types';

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
  journal: JournalSummary | null;
  webhookConfig: WebhookPublicConfig | null;
  autoStart: AutoStartStatus | null;
  geoLocations: GeoLocationOption[];
  timezones: Array<{ id: string; label: string }>;
  backups: BackupSummary[];
  onRefreshSession: () => Promise<void>;
  onEmergencyRestore: () => Promise<void>;
  notify: (msg: string) => void;
}

export const SystemAlertsTab: React.FC<Props> = ({
  systemEnv,
  exitInfo,
  state,
  journal,
  webhookConfig,
  autoStart,
  geoLocations,
  timezones,
  backups,
  onRefreshSession,
  onEmergencyRestore,
  notify
}) => {
  const [selectedTz, setSelectedTz] = useState(exitInfo?.suggestedWindowsTz || 'Pacific Standard Time');
  const [selectedGeoId, setSelectedGeoId] = useState<number>(exitInfo?.suggestedGeoId || 244);
  const [denyLocationService, setDenyLocationService] = useState(true);
  const [whEnabled, setWhEnabled] = useState(Boolean(webhookConfig?.enabled));
  const [whProvider, setWhProvider] = useState<'feishu' | 'dingtalk' | 'telegram' | 'generic'>(webhookConfig?.provider || 'feishu');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whChatId, setWhChatId] = useState(webhookConfig?.chatId || '');
  const [commandPreview, setCommandPreview] = useState<string>('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (exitInfo?.suggestedWindowsTz) setSelectedTz(exitInfo.suggestedWindowsTz);
  }, [exitInfo?.suggestedWindowsTz]);

  useEffect(() => {
    if (exitInfo?.suggestedGeoId) setSelectedGeoId(exitInfo.suggestedGeoId);
  }, [exitInfo?.suggestedGeoId]);

  useEffect(() => {
    if (!webhookConfig) return;
    setWhEnabled(webhookConfig.enabled);
    setWhProvider(webhookConfig.provider);
    setWhChatId(webhookConfig.chatId || '');
  }, [webhookConfig]);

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

  const handleLocationAlignment = async (restore: boolean) => {
    setBusy(true);
    try {
      const res = await apiPost<{ ok: boolean; error?: string; currentGeoId?: number; restoredGeoId?: number }>(
        '/api/protection/location',
        restore ? { restore: true } : { geoId: selectedGeoId, denyLocationService }
      );
      if (res.ok) {
        notify(restore ? `系统地区与定位权限已回滚 (GeoID ${res.restoredGeoId ?? '原值'})` : `系统地区已对齐为 GeoID ${res.currentGeoId}（可随时回滚）`);
      } else {
        notify(res.error || '地区与定位对齐失败');
      }
      await onRefreshSession();
    } catch (err) {
      notify(err instanceof Error ? err.message : '地区与定位操作失败');
    } finally {
      setBusy(false);
    }
  };

  const handleAutoStart = async (enable: boolean) => {
    setBusy(true);
    setCommandPreview('');
    try {
      const res = await apiPost<{ ok: boolean; error?: string; previewCommand?: string }>('/api/protection/autostart', { enable });
      if (res.ok) {
        notify(enable ? '已注册免 UAC 计划任务开机自启（登录后静默最小化到托盘）' : '已关闭计划任务开机自启');
      } else {
        notify(res.error || '需要管理员权限');
        if (res.previewCommand) setCommandPreview(res.previewCommand);
      }
      await onRefreshSession();
    } catch (err) {
      notify(err instanceof Error ? err.message : '开机自启设置失败');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveWebhook = async () => {
    setBusy(true);
    try {
      const patch: Record<string, unknown> = { enabled: whEnabled, provider: whProvider, chatId: whChatId };
      if (whUrl.trim()) patch.url = whUrl.trim();
      if (whSecret.trim()) patch.secret = whSecret.trim();
      const res = await apiPost<{ ok: boolean; webhookConfig?: WebhookPublicConfig; error?: string }>('/api/webhook/config', patch);
      if (res.ok) {
        setWhUrl('');
        setWhSecret('');
        notify(`已安全保存 Webhook 配置 (${res.webhookConfig?.encryptionMode || 'DPAPI'})`);
        await onRefreshSession();
      } else {
        notify(res.error || '保存 Webhook 失败');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存 Webhook 失败');
    } finally {
      setBusy(false);
    }
  };

  const handleTestWebhook = async () => {
    setBusy(true);
    try {
      const res = await apiPost<{ ok: boolean; error?: string; statusCode?: number }>('/api/webhook/test', {});
      notify(res.ok ? `Webhook 测试发送成功 (HTTP ${res.statusCode})` : `Webhook 测试失败: ${res.error || '请检查 URL 与加签密钥'}`);
      await onRefreshSession();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Webhook 测试失败');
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
          <h1 className="section-title">系统环境、远程告警与回滚台账</h1>
          <p className="section-desc">
            集中管理 Windows 时区与地区对齐、免 UAC 开机自启、DPAPI 加密 Webhook 告警推送及 WAL 崩溃恢复快照。
          </p>
        </div>
        <span className={`pill ${systemEnv?.isAdmin ? 'pill-ok' : 'pill-warn'}`}>
          {systemEnv?.isAdmin ? '管理员权限就绪' : '标准用户（地区对齐与 Webhook 可用；时区/开机自启需管理员）'}
        </span>
      </div>

      {commandPreview && (
        <div className="card" style={{ marginBottom: 16, borderColor: 'rgba(245, 158, 11, 0.4)' }}>
          <div className="card-header">
            <h3 className="card-title" style={{ color: 'var(--pill-warn-text)' }}>管理员命令预览（可复制手动核验执行）</h3>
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

      {/* Timezone + Location Alignment */}
      <div className="grid-2">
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

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <MapPin size={16} color="var(--accent-cyan)" /> Windows 地区 (GeoID) 与定位隐私对齐
            </h2>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
              当前: {systemEnv?.homeLocation || '--'} {systemEnv?.homeGeoId ? `(GeoID ${systemEnv.homeGeoId})` : ''}
            </span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0 }}>
            同步 Windows 系统地区（无需管理员权限）并可选关闭定位服务访问权限（<code>ConsentStore\location=Deny</code>），防止 Wi-Fi 三角定位泄露真实位置；变更前写入备份与 WAL 账本。
          </p>
          <div style={{ display: 'flex', gap: 10, marginBottom: 10, flexWrap: 'wrap' }}>
            <select
              className="select"
              style={{ flex: 1, minWidth: 220 }}
              value={selectedGeoId}
              onChange={(e) => setSelectedGeoId(Number(e.target.value))}
            >
              {geoLocations.map((loc) => (
                <option key={loc.geoId} value={loc.geoId}>{loc.label}</option>
              ))}
            </select>
          </div>
          <label className="toggle-row" style={{ marginBottom: 12 }}>
            <span>同步将 Windows 定位服务权限设为 Deny（当前: {systemEnv?.locationConsent || '系统默认'}）</span>
            <input
              type="checkbox"
              checked={denyLocationService}
              onChange={(e) => setDenyLocationService(e.target.checked)}
            />
          </label>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <button className="btn btn-primary" disabled={busy} onClick={() => handleLocationAlignment(false)}>
              应用地区与定位对齐
            </button>
            <button
              className="btn"
              disabled={busy || (state?.protection.originalGeoId === null && !state?.protection.locationConsentDenied)}
              onClick={() => handleLocationAlignment(true)}
            >
              <RotateCcw size={14} /> 回滚原始地区 {state?.protection.originalGeoId ? `(GeoID ${state.protection.originalGeoId})` : ''}
            </button>
          </div>
        </div>
      </div>

      {/* AutoStart + WAL Journal */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Power size={16} color="var(--accent-emerald)" /> 计划任务免 UAC 开机自启
            </h2>
            <span className={`pill ${autoStart?.pathMismatch ? 'pill-warn' : autoStart?.enabled ? 'pill-ok' : 'pill-info'}`}>
              {autoStart?.pathMismatch ? '路径已过期（指向旧版）' : autoStart?.enabled ? '已启用 (最高权限)' : '未启用'}
            </span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0 }}>
            注册 Windows 计划任务（<code>{autoStart?.taskName || 'ExitGuard_AutoStart'}</code>），登录系统时以最高权限静默最小化到托盘常驻守护，告别每次启动弹 UAC 弹窗。
          </p>
          {autoStart?.command && (
            <div className="mono" style={{ fontSize: 11.5, color: autoStart.pathMismatch ? 'var(--accent-amber)' : 'var(--text-muted)', marginBottom: 12, wordBreak: 'break-all' }}>
              任务目标: {autoStart.command}
              {autoStart.pathMismatch && autoStart.expectedCommand ? ` → 建议更新为 ${autoStart.expectedCommand}` : ''}
            </div>
          )}
          <div style={{ display: 'flex', gap: 10 }}>
            <button className="btn btn-primary" disabled={busy} onClick={() => handleAutoStart(true)}>
              {autoStart?.pathMismatch ? '更新为当前版本路径' : '启用免 UAC 开机自启'}
            </button>
            <button className="btn btn-danger" disabled={busy || !autoStart?.enabled} onClick={() => handleAutoStart(false)}>
              移除开机自启
            </button>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <ShieldCheck size={16} color="var(--accent-emerald)" /> WAL 崩溃恢复账本与零残留恢复
            </h2>
            <span className={`pill ${(journal?.pendingCount ?? 0) > 0 ? 'pill-info' : 'pill-ok'}`}>
              账本登记项: {journal?.pendingCount ?? 0}
            </span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0, marginBottom: 10 }}>
            所有防火墙、hosts 与时区变更在执行前均先写入 <code>.data/journal.json</code>（WAL 账本）。异常断电或强杀后下次启动自动清算；也可一键全量恢复网络。
          </p>
          {journal && journal.entries.length > 0 && (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 12 }}>
              {journal.entries.map((entry) => (
                <span key={entry.id} className="pill pill-info mono">
                  {entry.kind} · {new Date(entry.createdAt).toLocaleTimeString()}
                </span>
              ))}
            </div>
          )}
          <button
            className="btn btn-danger"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await onEmergencyRestore();
              } finally {
                setBusy(false);
              }
            }}
          >
            <RotateCcw size={13} /> 一键零残留恢复网络 (--restore)
          </button>
        </div>
      </div>

      {/* Encrypted Webhook Remote Alerts */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header" style={{ flexWrap: 'wrap' }}>
          <h2 className="card-title">
            <Bell size={16} color="var(--accent-violet)" /> Webhook 远程告警推送（飞书 / 钉钉 / Telegram / 通用）
          </h2>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <span className="pill pill-info">{webhookConfig?.encryptionMode || 'DPAPI 加密'}</span>
            {(webhookConfig?.queueLength ?? 0) > 0 && (
              <span className="pill pill-warn">待重试队列: {webhookConfig?.queueLength}</span>
            )}
            <span className={`pill ${webhookConfig?.enabled && webhookConfig?.hasUrl ? 'pill-ok' : 'pill-info'}`}>
              {webhookConfig?.enabled && webhookConfig?.hasUrl ? `已启用 (${webhookConfig.provider})` : '未启用'}
            </span>
          </div>
        </div>
        <p style={{ fontSize: 12.5, color: 'var(--text-muted)', marginTop: 0, marginBottom: 12 }}>
          漂移告警、TUN 掉线、硬熔断与自动恢复时同步推送到手机/群聊。URL 与加签密钥经 Windows DPAPI 加密存储于 <code>.data/webhook.json</code>，推送正文自动脱敏 IP 与主机名，失败自动进入持久化重试队列。
        </p>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 10, marginBottom: 12 }}>
          <label className="toggle-row" style={{ margin: 0 }}>
            <span>启用远程 Webhook 推送</span>
            <input type="checkbox" checked={whEnabled} onChange={(e) => setWhEnabled(e.target.checked)} />
          </label>
          <select
            className="select"
            value={whProvider}
            onChange={(e) => setWhProvider(e.target.value as 'feishu' | 'dingtalk' | 'telegram' | 'generic')}
          >
            <option value="feishu">飞书自定义机器人 (Feishu)</option>
            <option value="dingtalk">钉钉自定义机器人 (DingTalk)</option>
            <option value="telegram">Telegram Bot API</option>
            <option value="generic">通用 JSON Webhook</option>
          </select>
          <input
            className="input mono"
            type="password"
            placeholder={webhookConfig?.hasUrl ? `已配置: ${webhookConfig.urlPreview}（留空保持不变）` : 'Webhook URL (https://...)'}
            value={whUrl}
            onChange={(e) => setWhUrl(e.target.value)}
          />
          {whProvider === 'telegram' ? (
            <input
              className="input mono"
              placeholder="Telegram Chat ID"
              value={whChatId}
              onChange={(e) => setWhChatId(e.target.value)}
            />
          ) : (
            <input
              className="input mono"
              type="password"
              placeholder={webhookConfig?.hasSecret ? '已配置加签密钥（留空保持不变）' : '可选：机器人加签密钥 (Secret)'}
              value={whSecret}
              onChange={(e) => setWhSecret(e.target.value)}
            />
          )}
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <button className="btn btn-primary" disabled={busy} onClick={handleSaveWebhook}>
            安全保存 Webhook 配置
          </button>
          <button className="btn" disabled={busy || !webhookConfig?.hasUrl} onClick={handleTestWebhook}>
            发送脱敏测试告警
          </button>
          {webhookConfig?.lastDeliveredAt && (
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--accent-emerald)' }}>
              最近成功推送: {new Date(webhookConfig.lastDeliveredAt).toLocaleTimeString()}
            </span>
          )}
          {webhookConfig?.lastError && (
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--accent-amber)' }}>
              最近错误: {webhookConfig.lastError}
            </span>
          )}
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
