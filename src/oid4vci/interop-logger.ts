import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync } from 'fs';
import path from 'path';

export interface InteropLogEntry {
  timestamp: string;
  type: 'error' | 'warning' | 'info';
  category: 'metadata' | 'token' | 'proof' | 'issuance';
  message: string;
  details?: any;
}

const DATA_DIR = process.env.DATA_DIR ?? './data';
const LOG_PATH = path.join(DATA_DIR, 'wallet-interop.json');

// Older releases stored holder and credential identifiers in issuance details.
function removeIssuanceIdentifiers(entry: InteropLogEntry): boolean {
  if (entry.category !== 'issuance' || !entry.details || typeof entry.details !== 'object') return false;
  let changed = false;
  for (const key of ['holderEmail', 'credentialIds', 'credentialId']) {
    if (Object.hasOwn(entry.details, key)) {
      delete entry.details[key];
      changed = true;
    }
  }
  return changed;
}

function writeLogs(logs: InteropLogEntry[]) {
  const temp = LOG_PATH + '.' + process.pid + '.tmp';
  writeFileSync(temp, JSON.stringify(logs, null, 2), { mode: 0o600 });
  renameSync(temp, LOG_PATH);
}

function readLogs(): InteropLogEntry[] {
  if (!existsSync(LOG_PATH)) return [];
  const logs = JSON.parse(readFileSync(LOG_PATH, 'utf-8')) as InteropLogEntry[];
  let changed = false;
  for (const entry of logs) {
    if (removeIssuanceIdentifiers(entry)) changed = true;
  }
  if (changed) writeLogs(logs);
  return logs;
}

export function logInterop(entry: Omit<InteropLogEntry, 'timestamp'>) {
  try {
    const fullEntry: InteropLogEntry = {
      timestamp: new Date().toISOString(),
      ...entry
    };

    if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

    let logs = readLogs();
    removeIssuanceIdentifiers(fullEntry);
    logs.unshift(fullEntry);
    if (logs.length > 100) logs = logs.slice(0, 100); // Keep last 100

    writeLogs(logs);
  } catch (err) {
    console.error('[interop-logger] Failed to log:', err);
  }
}

export function getInteropLogs(): InteropLogEntry[] {
  try {
    return readLogs();
  } catch {
    return [];
  }
}
