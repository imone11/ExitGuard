import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DATA_DIR, ensureDataDirs } from './state.mjs';

export const JOURNAL_FILE = path.join(DATA_DIR, 'journal.json');

function createEmptyJournal(pid = process.pid) {
  return {
    version: 1,
    sessionPid: pid,
    startedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    cleanShutdown: true,
    entries: []
  };
}

export function loadJournal(filePath = JOURNAL_FILE) {
  ensureDataDirs();
  if (!fs.existsSync(filePath)) {
    return createEmptyJournal();
  }
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return {
      version: 1,
      sessionPid: Number(raw.sessionPid) || 0,
      startedAt: raw.startedAt || new Date().toISOString(),
      updatedAt: raw.updatedAt || new Date().toISOString(),
      cleanShutdown: raw.cleanShutdown !== false,
      entries: Array.isArray(raw.entries) ? raw.entries : []
    };
  } catch {
    return createEmptyJournal();
  }
}

export function saveJournal(journal, filePath = JOURNAL_FILE) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const next = {
    ...journal,
    version: 1,
    updatedAt: new Date().toISOString()
  };
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2), 'utf8');
  fs.renameSync(tmp, filePath);
  return next;
}

/**
 * Inspect previous journal state on startup and mark current session active.
 * If the previous session exited uncleanly with pending OS mutations, return them for idempotent recovery.
 */
export function markSessionStarted(pid = process.pid, filePath = JOURNAL_FILE) {
  const prev = loadJournal(filePath);
  const hadUncleanExit = !prev.cleanShutdown && prev.entries.length > 0;
  const pendingEntries = hadUncleanExit ? [...prev.entries] : [];

  saveJournal(
    {
      ...prev,
      sessionPid: pid,
      startedAt: new Date().toISOString(),
      cleanShutdown: false
    },
    filePath
  );

  return {
    hadUncleanExit,
    previousPid: prev.sessionPid,
    pendingEntries
  };
}

/**
 * WAL (Write-Ahead Log): record a system mutation intent BEFORE mutating OS state.
 */
export function recordJournalEntry(kind, meta = {}, filePath = JOURNAL_FILE) {
  const journal = loadJournal(filePath);
  const entry = {
    id: crypto.randomUUID(),
    kind,
    createdAt: new Date().toISOString(),
    meta
  };
  // Deduplicate same kind so repeated updates keep latest metadata cleanly
  const filtered = journal.entries.filter((e) => e.kind !== kind);
  filtered.push(entry);
  saveJournal(
    {
      ...journal,
      sessionPid: journal.sessionPid || process.pid,
      cleanShutdown: false,
      entries: filtered
    },
    filePath
  );
  return entry;
}

export function clearJournalEntries(kinds = [], filePath = JOURNAL_FILE) {
  const journal = loadJournal(filePath);
  const kindSet = new Set(Array.isArray(kinds) ? kinds : [kinds]);
  const remaining = kindSet.size === 0 ? [] : journal.entries.filter((e) => !kindSet.has(e.kind));
  return saveJournal(
    {
      ...journal,
      entries: remaining
    },
    filePath
  );
}

export function markCleanShutdown(filePath = JOURNAL_FILE) {
  const journal = loadJournal(filePath);
  return saveJournal(
    {
      ...journal,
      cleanShutdown: true
    },
    filePath
  );
}

export function getJournalSummary(filePath = JOURNAL_FILE) {
  const journal = loadJournal(filePath);
  return {
    path: filePath,
    cleanShutdown: journal.cleanShutdown,
    sessionPid: journal.sessionPid,
    updatedAt: journal.updatedAt,
    pendingCount: journal.entries.length,
    entries: journal.entries
  };
}
