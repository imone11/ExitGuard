import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { DATA_DIR, ensureDataDirs } from './state.mjs';

const execFileAsync = promisify(execFile);

const WEBHOOK_CONFIG_FILE = path.join(DATA_DIR, 'webhook.json');
const WEBHOOK_QUEUE_FILE = path.join(DATA_DIR, 'webhook-queue.json');
const MAX_QUEUE_ITEMS = 20;
const MAX_RETRY_ATTEMPTS = 5;

const VALID_PROVIDERS = new Set(['feishu', 'dingtalk', 'telegram', 'generic']);

/**
 * Strip raw IPv4 addresses and local hostname before any alert leaves the machine.
 */
export function redactWebhookText(text = '', hostname = os.hostname()) {
  let out = String(text || '');
  // Mask IPv4 addresses (except 0.0.0.0 / 127.0.0.1)
  out = out.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (full, a, b) => {
    if (full === '0.0.0.0' || full === '127.0.0.1') return full;
    return `${a}.${b}.*.*`;
  });
  if (hostname && hostname.length >= 3) {
    const escaped = hostname.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = out.replace(new RegExp(escaped, 'gi'), '[LOCAL-HOST]');
  }
  return out;
}

export function maskWebhookUrl(rawUrl = '') {
  if (!rawUrl) return '';
  try {
    const u = new URL(rawUrl);
    const pathPreview = u.pathname.length > 14 ? `${u.pathname.slice(0, 10)}***` : '***';
    return `${u.protocol}//${u.host}${pathPreview}`;
  } catch {
    return '***';
  }
}

async function dpapiProtect(plaintext = '') {
  if (!plaintext) return '';
  if (process.platform !== 'win32') {
    return `plain:${Buffer.from(plaintext, 'utf8').toString('base64')}`;
  }
  try {
    const b64 = Buffer.from(plaintext, 'utf8').toString('base64');
    const ps = `Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String('${b64}'); $p=[System.Security.Cryptography.ProtectedData]::Protect($b,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($p)`;
    const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], {
      timeout: 4000,
      windowsHide: true
    });
    const out = stdout.trim();
    if (out) return `dpapi:${out}`;
  } catch {
    // fallback if DPAPI unavailable in restricted shell
  }
  return `plain:${Buffer.from(plaintext, 'utf8').toString('base64')}`;
}

async function dpapiUnprotect(stored = '') {
  if (!stored) return '';
  if (stored.startsWith('plain:')) {
    return Buffer.from(stored.slice(6), 'base64').toString('utf8');
  }
  if (stored.startsWith('dpapi:') && process.platform === 'win32') {
    try {
      const b64 = stored.slice(6);
      const ps = `Add-Type -AssemblyName System.Security; $p=[Convert]::FromBase64String('${b64}'); $b=[System.Security.Cryptography.ProtectedData]::Unprotect($p,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($b)`;
      const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], {
        timeout: 4000,
        windowsHide: true
      });
      const out = stdout.trim();
      if (out) return Buffer.from(out, 'base64').toString('utf8');
    } catch {
      return '';
    }
  }
  return '';
}

function readJsonSafe(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJsonAtomic(filePath, data) {
  ensureDataDirs();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, filePath);
}

function loadRawConfig(configPath = WEBHOOK_CONFIG_FILE) {
  return readJsonSafe(configPath, {
    enabled: false,
    provider: 'feishu',
    encryptedUrl: '',
    urlPreview: '',
    encryptedSecret: '',
    hasSecret: false,
    chatId: '',
    lastDeliveredAt: null,
    lastError: ''
  });
}

export function loadWebhookQueue(queuePath = WEBHOOK_QUEUE_FILE) {
  const arr = readJsonSafe(queuePath, []);
  return Array.isArray(arr) ? arr : [];
}

function saveWebhookQueue(queue, queuePath = WEBHOOK_QUEUE_FILE) {
  const pruned = queue.slice(-MAX_QUEUE_ITEMS);
  writeJsonAtomic(queuePath, pruned);
  return pruned;
}

export function getWebhookPublicConfig(configPath = WEBHOOK_CONFIG_FILE, queuePath = WEBHOOK_QUEUE_FILE) {
  const cfg = loadRawConfig(configPath);
  const queue = loadWebhookQueue(queuePath);
  return {
    enabled: Boolean(cfg.enabled),
    provider: VALID_PROVIDERS.has(cfg.provider) ? cfg.provider : 'feishu',
    hasUrl: Boolean(cfg.encryptedUrl),
    urlPreview: cfg.urlPreview || '',
    hasSecret: Boolean(cfg.hasSecret && cfg.encryptedSecret),
    encryptionMode: cfg.encryptedUrl?.startsWith('dpapi:') ? 'Windows DPAPI' : cfg.encryptedUrl ? 'Local Encoded' : '未配置',
    chatId: cfg.chatId || '',
    queueLength: queue.length,
    lastDeliveredAt: cfg.lastDeliveredAt || null,
    lastError: cfg.lastError || ''
  };
}

export async function saveWebhookConfig(patch = {}, configPath = WEBHOOK_CONFIG_FILE) {
  const current = loadRawConfig(configPath);
  const next = { ...current };

  if (typeof patch.enabled === 'boolean') next.enabled = patch.enabled;
  if (typeof patch.provider === 'string' && VALID_PROVIDERS.has(patch.provider)) {
    next.provider = patch.provider;
  }
  if (typeof patch.chatId === 'string') {
    next.chatId = patch.chatId.trim().slice(0, 80);
  }
  if (typeof patch.url === 'string') {
    const trimmed = patch.url.trim();
    if (!trimmed) {
      next.encryptedUrl = '';
      next.urlPreview = '';
    } else {
      if (!/^https?:\/\//i.test(trimmed)) {
        throw new Error('Webhook URL 必须以 https:// 或 http:// 开头');
      }
      next.encryptedUrl = await dpapiProtect(trimmed);
      next.urlPreview = maskWebhookUrl(trimmed);
    }
  }
  if (typeof patch.secret === 'string') {
    const trimmed = patch.secret.trim();
    if (patch.clearSecret) {
      next.encryptedSecret = '';
      next.hasSecret = false;
    } else if (trimmed) {
      next.encryptedSecret = await dpapiProtect(trimmed);
      next.hasSecret = true;
    }
  } else if (patch.clearSecret) {
    next.encryptedSecret = '';
    next.hasSecret = false;
  }

  writeJsonAtomic(configPath, next);
  return getWebhookPublicConfig(configPath);
}

/**
 * Pure payload & signing builder (unit-testable).
 */
export function buildWebhookRequest({ provider = 'feishu', url, secret = '', chatId = '', alert, nowMs = Date.now() }) {
  const safeTitle = redactWebhookText(alert.title || 'ExitGuard 告警');
  const safeBody = redactWebhookText(alert.body || '');
  const isoTime = new Date(nowMs).toISOString();
  const levelTag = alert.level === 'risk' ? '[高危]' : alert.level === 'warn' ? '[警告]' : alert.level === 'ok' ? '[恢复]' : '[通知]';
  const combinedText = `${levelTag} ${safeTitle}\n${safeBody}\n时间: ${isoTime}`;

  let targetUrl = url;
  let payload;

  if (provider === 'feishu') {
    payload = {
      msg_type: 'text',
      content: { text: combinedText }
    };
    if (secret) {
      const timestamp = String(Math.floor(nowMs / 1000));
      const stringToSign = `${timestamp}\n${secret}`;
      const sign = crypto.createHmac('sha256', stringToSign).update('').digest('base64');
      payload.timestamp = timestamp;
      payload.sign = sign;
    }
  } else if (provider === 'dingtalk') {
    payload = {
      msgtype: 'text',
      text: { content: combinedText }
    };
    if (secret) {
      const timestamp = String(nowMs);
      const stringToSign = `${timestamp}\n${secret}`;
      const sign = encodeURIComponent(crypto.createHmac('sha256', secret).update(stringToSign).digest('base64'));
      const sep = targetUrl.includes('?') ? '&' : '?';
      targetUrl = `${targetUrl}${sep}timestamp=${timestamp}&sign=${sign}`;
    }
  } else if (provider === 'telegram') {
    payload = {
      chat_id: chatId,
      text: combinedText,
      disable_web_page_preview: true
    };
  } else {
    payload = {
      source: 'ExitGuard',
      level: alert.level || 'info',
      eventType: alert.eventType || 'alert',
      title: safeTitle,
      body: safeBody,
      timestamp: isoTime
    };
  }

  return { targetUrl, payload };
}

function postJsonDirect(targetUrl, payload, timeoutMs = 5000) {
  return new Promise((resolve) => {
    let u;
    try {
      u = new URL(targetUrl);
    } catch {
      resolve({ ok: false, statusCode: 0, error: 'INVALID_WEBHOOK_URL' });
      return;
    }
    const bodyStr = JSON.stringify(payload);
    const transport = u.protocol === 'http:' ? http : https;
    const req = transport.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        path: u.pathname + u.search,
        method: 'POST',
        timeout: timeoutMs,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(bodyStr)
        }
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const ok = (res.statusCode || 0) >= 200 && (res.statusCode || 0) < 300;
          resolve({ ok, statusCode: res.statusCode || 0, body: text.slice(0, 300), error: ok ? '' : `HTTP ${res.statusCode}` });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, statusCode: 0, error: 'WEBHOOK_TIMEOUT' });
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.code || err.message });
    });
    req.write(bodyStr);
    req.end();
  });
}

async function deliverSingleAlert(alert, { force = false, configPath = WEBHOOK_CONFIG_FILE } = {}) {
  const cfg = loadRawConfig(configPath);
  if (!force && !cfg.enabled) {
    return { skipped: true, ok: false, error: 'Webhook 未启用' };
  }
  const url = await dpapiUnprotect(cfg.encryptedUrl);
  if (!url) {
    return { skipped: false, ok: false, error: '未配置有效 Webhook URL' };
  }
  const secret = await dpapiUnprotect(cfg.encryptedSecret);
  const { targetUrl, payload } = buildWebhookRequest({
    provider: cfg.provider,
    url,
    secret,
    chatId: cfg.chatId,
    alert
  });

  const res = await postJsonDirect(targetUrl, payload, 5500);
  if (res.ok) {
    cfg.lastDeliveredAt = new Date().toISOString();
    cfg.lastError = '';
  } else {
    cfg.lastError = `${res.error || '发送失败'} (${new Date().toLocaleTimeString()})`;
  }
  writeJsonAtomic(configPath, cfg);
  return res;
}

export async function sendWebhookAlert(alert, { enqueueOnFail = true, force = false, configPath = WEBHOOK_CONFIG_FILE, queuePath = WEBHOOK_QUEUE_FILE } = {}) {
  const res = await deliverSingleAlert(alert, { force, configPath });
  if (res.skipped || res.ok || !enqueueOnFail) return res;

  // Enqueue failed delivery for persistent exponential-backoff retry
  const queue = loadWebhookQueue(queuePath);
  queue.push({
    id: crypto.randomUUID(),
    createdAt: new Date().toISOString(),
    nextRetryAt: Date.now() + 30_000,
    attempts: 1,
    lastError: res.error || 'SEND_FAILED',
    alert: {
      level: alert.level || 'info',
      eventType: alert.eventType || 'alert',
      title: redactWebhookText(alert.title || ''),
      body: redactWebhookText(alert.body || '')
    }
  });
  saveWebhookQueue(queue, queuePath);
  return { ...res, queued: true };
}

export async function flushWebhookRetryQueue(configPath = WEBHOOK_CONFIG_FILE, queuePath = WEBHOOK_QUEUE_FILE) {
  const cfg = loadRawConfig(configPath);
  if (!cfg.enabled || !cfg.encryptedUrl) return { processed: 0, remaining: loadWebhookQueue(queuePath).length };

  const queue = loadWebhookQueue(queuePath);
  if (queue.length === 0) return { processed: 0, remaining: 0 };

  const now = Date.now();
  const cutoff24h = now - 24 * 3600 * 1000;
  const remaining = [];
  let processed = 0;

  for (const item of queue) {
    if (!item || Date.parse(item.createdAt) < cutoff24h || (item.attempts || 0) >= MAX_RETRY_ATTEMPTS) {
      continue; // expire stale or exhausted item
    }
    if ((item.nextRetryAt || 0) > now) {
      remaining.push(item);
      continue;
    }
    processed++;
    const res = await deliverSingleAlert(item.alert, { force: false, configPath });
    if (!res.ok) {
      const nextAttempts = (item.attempts || 1) + 1;
      if (nextAttempts < MAX_RETRY_ATTEMPTS) {
        remaining.push({
          ...item,
          attempts: nextAttempts,
          lastError: res.error || 'RETRY_FAILED',
          nextRetryAt: now + Math.min(15 * 60_000, 30_000 * Math.pow(2, nextAttempts - 1))
        });
      }
    }
  }

  saveWebhookQueue(remaining, queuePath);
  return { processed, remaining: remaining.length };
}
