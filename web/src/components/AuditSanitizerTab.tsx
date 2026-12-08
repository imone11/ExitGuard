import React, { useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Copy, Download, FileCheck2, FileText, Sparkles, Upload } from 'lucide-react';
import { apiPost } from '../api';
import type { BrowserSignal, HealthReportData, SanitizeResponse } from '../types';

interface Props {
  browserSignals: BrowserSignal[];
  browserHost: 'electron' | 'browser';
  maskSensitive: boolean;
  onToggleMask: (val: boolean) => void;
  notify: (msg: string) => void;
}

const CAT_BADGE_CLASS: Record<string, string> = {
  cyan: 'pill-info',
  amber: 'pill-warn',
  violet: 'pill-violet',
  rose: 'pill-risk'
};

export const AuditSanitizerTab: React.FC<Props> = ({ browserSignals, browserHost, maskSensitive, onToggleMask, notify }) => {
  const [report, setReport] = useState<HealthReportData | null>(null);
  const [markdown, setMarkdown] = useState('');
  const [loadingReport, setLoadingReport] = useState(false);
  const [openEvidence, setOpenEvidence] = useState<string | null>(null);

  const [sanitizing, setSanitizing] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [fileName, setFileName] = useState('');
  const [sanitizeRes, setSanitizeRes] = useState<SanitizeResponse | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleGenerateReport = async () => {
    setLoadingReport(true);
    try {
      const res = await apiPost<{ ok: boolean; report: HealthReportData; markdown: string }>('/api/health-report', {
        browserSignals,
        browserHost,
        maskSensitive
      });
      setReport(res.report);
      setMarkdown(res.markdown);
      notify('健康检测与复盘报告已生成（严格本地只读，零数据上传）');
    } catch (err) {
      notify(err instanceof Error ? err.message : '生成报告失败');
    } finally {
      setLoadingReport(false);
    }
  };

  const handleCopyMarkdown = async () => {
    if (!markdown) return;
    await navigator.clipboard.writeText(markdown);
    notify('Markdown 复盘报告已复制到剪贴板');
  };

  const handleDownloadMarkdown = () => {
    if (!markdown) return;
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `exitguard-report-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const processFile = async (file: File) => {
    if (file.size > 16 * 1024 * 1024) {
      notify('单文件限制 16MB 以内');
      return;
    }
    setSanitizing(true);
    setFileName(file.name);
    setSanitizeRes(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      const base64 = btoa(bin);
      const res = await apiPost<SanitizeResponse>('/api/sanitize', {
        fileName: file.name,
        base64
      });
      setSanitizeRes(res);
      notify(`清洗完成 (${res.format})：处理了 ${res.removed.length} 项敏感元数据`);
    } catch (err) {
      notify(err instanceof Error ? err.message : '文件清洗失败');
    } finally {
      setSanitizing(false);
    }
  };

  const handleDownloadCleaned = () => {
    if (!sanitizeRes) return;
    const bin = atob(sanitizeRes.cleanedBase64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    const mime =
      sanitizeRes.format === 'PNG' ? 'image/png' : sanitizeRes.format === 'JPEG' ? 'image/jpeg' : 'application/pdf';
    const blob = new Blob([arr], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const dot = fileName.lastIndexOf('.');
    const cleanName = dot > 0 ? `${fileName.slice(0, dot)}_clean${fileName.slice(dot)}` : `${fileName}_clean`;
    a.href = url;
    a.download = cleanName;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">健康检测封号复盘与文件元数据清洗</h1>
          <p className="section-desc">
            按「网络与防护 / 运行环境 / 账号与配置指纹 / 历史溯源」4 大类汇总证据并导出 Markdown；支持本地清洗 PNG / JPEG / PDF 敏感元数据。
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 6 }}>
            <input type="checkbox" checked={maskSensitive} onChange={(e) => onToggleMask(e.target.checked)} />
            导出时自动打码 IP 与主机名
          </label>
          <button className="btn btn-primary" disabled={loadingReport} onClick={handleGenerateReport}>
            <FileText size={14} /> {loadingReport ? '汇总中…' : '生成健康复盘报告'}
          </button>
        </div>
      </div>

      {/* Health Postmortem Section */}
      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-header">
          <h2 className="card-title">
            <FileText size={16} color="var(--accent-cyan)" /> 四维健康检测与封号复盘分析
          </h2>
          {report && (
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn btn-sm" onClick={handleCopyMarkdown}>
                <Copy size={13} /> 复制 Markdown
              </button>
              <button className="btn btn-sm btn-primary" onClick={handleDownloadMarkdown}>
                <Download size={13} /> 导出 .md 文件
              </button>
            </div>
          )}
        </div>

        {!report ? (
          <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
            点击右上角「生成健康复盘报告」，自动汇总本机主动探测、浏览器信号、Claude/Codex/Gemini 只读配置与近 14 天客户端日志线索（绝不读取或暴露 Cookie/Token/API Key）。
          </div>
        ) : (
          <div>
            <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
              <span className="pill pill-risk">高风险: {report.summary.riskCount}</span>
              <span className="pill pill-warn">警告: {report.summary.warnCount}</span>
              <span className="pill pill-ok">正常: {report.summary.okCount}</span>
              <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)', marginLeft: 'auto' }}>
                生成于 {new Date(report.generatedAt).toLocaleString()}
              </span>
            </div>

            <div className="grid-2">
              {report.categories.map((cat) => (
                <div key={cat.id} className="toggle-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className={`pill ${CAT_BADGE_CLASS[cat.color] || 'pill-info'}`}>{cat.title}</span>
                    <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{cat.items.length} 项</span>
                  </div>
                  <div className="signal-list">
                    {cat.items.map((item) => {
                      const key = `${cat.id}:${item.id}`;
                      const open = openEvidence === key;
                      return (
                        <div key={key} className="signal-row">
                          <div
                            style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, padding: '8px 10px', cursor: 'pointer' }}
                            onClick={() => setOpenEvidence(open ? null : key)}
                          >
                            <div style={{ minWidth: 0 }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                                <span className={`pill pill-${item.status}`}>
                                  {item.status === 'risk' ? '风险' : item.status === 'warn' ? '警告' : item.status === 'ok' ? '通过' : '信息'}
                                </span>
                                <strong style={{ fontSize: 12.5 }}>{item.title}</strong>
                              </div>
                              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>{item.summary}</div>
                            </div>
                            {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                          </div>
                          {open && (
                            <div className="signal-detail">
                              <div className="code-block" style={{ maxHeight: 180 }}>{item.evidence}</div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Metadata Sanitizer */}
      <div className="card">
        <div className="card-header">
          <h2 className="card-title">
            <Sparkles size={16} color="var(--accent-emerald)" /> PNG / JPEG / PDF 敏感元数据本地清洗
          </h2>
          <span className="pill pill-ok">100% 本地二进制处理 · 无云端上传</span>
        </div>
        <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0 }}>
          在向 AI 站点上传截图、照片或文档前，自动剥离 PNG (<code>tEXt / iTXt / zTXt / eXIf / tIME</code>)、JPEG (<code>EXIF / XMP / IPTC / COM</code>) 与 PDF (<code>Author / Creator / Producer / CreationDate / XMP</code>) 中携带的操作系统、时区、中文路径与软件指纹。
        </p>

        <input
          ref={fileInputRef}
          type="file"
          accept=".png,.jpg,.jpeg,.pdf"
          style={{ display: 'none' }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) processFile(f);
            e.target.value = '';
          }}
        />

        <div
          className={`dropzone ${dragOver ? 'dragover' : ''}`}
          onClick={() => fileInputRef.current?.click()}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            const f = e.dataTransfer.files?.[0];
            if (f) processFile(f);
          }}
        >
          <Upload size={26} color="var(--accent-emerald)" style={{ marginBottom: 8 }} />
          <div style={{ fontWeight: 600, fontSize: 14 }}>
            {sanitizing ? '正在本地解析并清洗元数据…' : '拖放 PNG / JPEG / PDF 文件到此处，或点击选择文件'}
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
            PDF 采用等长偏移安全覆写，保持交叉引用表 (xref) 100% 完整无损
          </div>
        </div>

        {sanitizeRes && (
          <div style={{ marginTop: 16 }}>
            <div className="toggle-row" style={{ marginBottom: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <FileCheck2 size={18} color="var(--accent-emerald)" />
                <div>
                  <strong className="mono">{fileName}</strong>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    格式 {sanitizeRes.format} · 原始 {(sanitizeRes.originalBytes / 1024).toFixed(1)} KB → 清洗后 {(sanitizeRes.cleanedBytes / 1024).toFixed(1)} KB · 清除 {sanitizeRes.removed.length} 项元数据 ({sanitizeRes.wipedBytes} B)
                  </div>
                </div>
              </div>
              <button className="btn btn-primary" onClick={handleDownloadCleaned}>
                <Download size={14} /> 下载净化后文件
              </button>
            </div>

            {sanitizeRes.removed.length === 0 ? (
              <div style={{ fontSize: 12.5, color: 'var(--accent-emerald)' }}>该文件未检测到可疑敏感元数据块，非常干净。</div>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>已清除元数据标签</th>
                    <th>字节数</th>
                    <th>摘要预览</th>
                  </tr>
                </thead>
                <tbody>
                  {sanitizeRes.removed.map((r, i) => (
                    <tr key={`${r.tag}-${i}`}>
                      <td className="mono">{r.tag}</td>
                      <td className="mono">{r.bytes} B</td>
                      <td className="mono" style={{ color: 'var(--text-muted)' }}>{r.preview || '--'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
