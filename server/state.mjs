import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');
export const DATA_DIR = process.env.ENVGUARD_DATA_DIR
  ? path.resolve(process.env.ENVGUARD_DATA_DIR)
  : path.join(ROOT_DIR, '.data');
export const BACKUPS_DIR = path.join(DATA_DIR, 'backups');
export const PROFILE_DIR = path.join(DATA_DIR, 'managed-browser-profile');
const STATE_FILE = path.join(DATA_DIR, 'state.json');

export const DEFAULT_SETTINGS = {
  platforms: ['claude', 'openai', 'gemini'],
  monitorEnabled: true,
  monitorIntervalSec: 10,
  autoSessionGuard: true,
  persistAntiDirectOnExit: true,
  keepLockOnExit: false,
  driftHardCut: false,
  failClosedRestricted: true,
  driftDebounceCount: 2,
  autoRecoverOnCompliant: true,
  noDirectFallback: true,
  desktopNotifications: true,
  firewallQuic: true,
  firewallIpv6: false,
  firewallUdpLeak: true,
  firewallPhysicalAntiDirect: true,
  firewallPerAppBlock: true,
  killGuiAppsOnTrip: false,
  proxyGroupName: 'AI-Dedicated',
  maskSensitiveInReport: true,
  anchor: {
    mode: 'off', // 'off' | 'country' | 'region' | 'city' | 'ip'
    countryCode: '',
    region: '',
    city: '',
    ip: '',
    lockedAt: null
  },
  platformPolicies: {
    claude: { enabled: false, allowedCountries: [], allowedIps: [] },
    openai: { enabled: false, allowedCountries: [], allowedIps: [] },
    gemini: { enabled: false, allowedCountries: [], allowedIps: [] }
  }
};

export function createInitialState() {
  return {
    version: 9,
    settings: structuredClone(DEFAULT_SETTINGS),
    protection: {
      active: false,
      activatedAt: null,
      hostsLocked: false,
      firewallRules: [],
      originalTimezone: null,
      appliedTimezone: null,
      originalGeoId: null,
      appliedGeoId: null,
      originalLocationConsent: null,
      locationConsentDenied: false,
      managedBrowserPid: null,
      lastBackupId: null
    },
    baseline: null,
    lastExit: null,
    exitHistory: [],
    driftCount: 0,
    tunDropCount: 0,
    driftEvents: [],
    tunDropEvents: [],
    events: []
  };
}

export function pruneWindowEvents(list, maxHours = 24, nowMs = Date.now()) {
  if (!Array.isArray(list)) return [];
  const cutoff = nowMs - maxHours * 3600 * 1000;
  return list.filter((ts) => {
    const t = Date.parse(ts);
    return Number.isFinite(t) && t >= cutoff;
  }).slice(-300);
}

export function countEventsInHours(list, hours, nowMs = Date.now()) {
  if (!Array.isArray(list) || list.length === 0) return 0;
  const cutoff = nowMs - hours * 3600 * 1000;
  let n = 0;
  for (const ts of list) {
    const t = Date.parse(ts);
    if (Number.isFinite(t) && t >= cutoff) n += 1;
  }
  return n;
}

export function recordWindowEvent(state, field, nowIso = new Date().toISOString()) {
  const existing = Array.isArray(state[field]) ? state[field] : [];
  existing.push(nowIso);
  state[field] = pruneWindowEvents(existing, 24);
  if (field === 'driftEvents') state.driftCount = state[field].length;
  if (field === 'tunDropEvents') state.tunDropCount = state[field].length;
}

export function ensureDataDirs() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(BACKUPS_DIR, { recursive: true });
  fs.mkdirSync(PROFILE_DIR, { recursive: true });
}

export function loadState() {
  ensureDataDirs();
  if (!fs.existsSync(STATE_FILE)) {
    const initial = createInitialState();
    saveState(initial);
    return initial;
  }
  try {
    const raw = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    const initial = createInitialState();
    const migratedSettings = {
      ...initial.settings,
      ...(raw.settings || {}),
      anchor: {
        ...initial.settings.anchor,
        ...(raw.settings?.anchor || {})
      },
      platformPolicies: {
        claude: { ...initial.settings.platformPolicies.claude, ...(raw.settings?.platformPolicies?.claude || {}) },
        openai: { ...initial.settings.platformPolicies.openai, ...(raw.settings?.platformPolicies?.openai || {}) },
        gemini: { ...initial.settings.platformPolicies.gemini, ...(raw.settings?.platformPolicies?.gemini || {}) }
      }
    };
    // Upgrade older state versions smoothly
    if (!raw.version || raw.version < 2) {
      migratedSettings.autoSessionGuard = true;
      migratedSettings.firewallQuic = true;
      migratedSettings.firewallUdpLeak = true;
      migratedSettings.keepLockOnExit = false;
    }
    if (!raw.version || raw.version < 3) {
      migratedSettings.firewallPhysicalAntiDirect = true;
      if (!migratedSettings.monitorIntervalSec || migratedSettings.monitorIntervalSec >= 60) {
        migratedSettings.monitorIntervalSec = 10;
      }
    }
    if (!raw.version || raw.version < 6) {
      migratedSettings.failClosedRestricted = migratedSettings.failClosedRestricted ?? true;
      migratedSettings.driftDebounceCount = migratedSettings.driftDebounceCount ?? 2;
      migratedSettings.autoRecoverOnCompliant = migratedSettings.autoRecoverOnCompliant ?? true;
      migratedSettings.noDirectFallback = migratedSettings.noDirectFallback ?? true;
      migratedSettings.desktopNotifications = migratedSettings.desktopNotifications ?? true;
      migratedSettings.firewallPerAppBlock = migratedSettings.firewallPerAppBlock ?? true;
    }
    if (!raw.version || raw.version < 7) {
      migratedSettings.killGuiAppsOnTrip = migratedSettings.killGuiAppsOnTrip ?? false;
    }
    if (!raw.version || raw.version < 8) {
      migratedSettings.autoSessionGuard = true;
    }
    if (!raw.version || raw.version < 9) {
      migratedSettings.persistAntiDirectOnExit = migratedSettings.persistAntiDirectOnExit ?? true;
    }
    const driftEvents = pruneWindowEvents(raw.driftEvents, 24);
    const tunDropEvents = pruneWindowEvents(raw.tunDropEvents, 24);
    return {
      ...initial,
      ...raw,
      version: 9,
      settings: migratedSettings,
      protection: {
        ...initial.protection,
        ...(raw.protection || {})
      },
      driftEvents,
      tunDropEvents,
      driftCount: driftEvents.length,
      tunDropCount: tunDropEvents.length,
      exitHistory: Array.isArray(raw.exitHistory) ? raw.exitHistory.slice(-120) : [],
      events: Array.isArray(raw.events) ? raw.events.slice(-200) : []
    };
  } catch {
    const initial = createInitialState();
    saveState(initial);
    return initial;
  }
}

export function saveState(state) {
  ensureDataDirs();
  const tmp = `${STATE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), 'utf8');
  fs.renameSync(tmp, STATE_FILE);
}

export function appendEvent(state, level, category, title, detail = '') {
  const entry = {
    id: crypto.randomUUID(),
    at: new Date().toISOString(),
    level, // 'info' | 'warn' | 'risk' | 'ok'
    category, // 'network' | 'protection' | 'drift' | 'system' | 'audit'
    title,
    detail
  };
  state.events.push(entry);
  if (state.events.length > 200) {
    state.events = state.events.slice(-200);
  }
  saveState(state);
  return entry;
}

export function writeBackup(label, payload) {
  ensureDataDirs();
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const id = `${stamp}_${label}`;
  const filePath = path.join(BACKUPS_DIR, `${id}.json`);
  fs.writeFileSync(filePath, JSON.stringify({ id, label, createdAt: new Date().toISOString(), ...payload }, null, 2), 'utf8');
  return { id, filePath };
}

export function listBackups() {
  ensureDataDirs();
  const files = fs.readdirSync(BACKUPS_DIR).filter((f) => f.endsWith('.json')).sort().reverse();
  return files.slice(0, 30).map((f) => {
    const full = path.join(BACKUPS_DIR, f);
    try {
      const data = JSON.parse(fs.readFileSync(full, 'utf8'));
      return {
        id: data.id || f.replace(/\.json$/, ''),
        label: data.label || 'snapshot',
        createdAt: data.createdAt || null,
        hasHosts: typeof data.hostsContent === 'string',
        originalTimezone: data.originalTimezone || null
      };
    } catch {
      return { id: f.replace(/\.json$/, ''), label: 'corrupt', createdAt: null, hasHosts: false, originalTimezone: null };
    }
  });
}

export function readBackup(id) {
  const safeId = path.basename(id).replace(/[^a-zA-Z0-9._-]/g, '');
  const full = path.join(BACKUPS_DIR, `${safeId}.json`);
  if (!fs.existsSync(full)) return null;
  return JSON.parse(fs.readFileSync(full, 'utf8'));
}
