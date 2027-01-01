import { existsSync, mkdirSync, openSync, writeFileSync, fsyncSync, closeSync, renameSync, unlinkSync, readdirSync } from 'fs';
import { basename, dirname, join } from 'path';
import { randomUUID } from 'crypto';

/**
 * The new content is in place, but the directory fsync failed: it is visible
 * now and may or may not survive a power loss. Not the same as "not written".
 */
export class DurabilityUnconfirmedError extends Error {
  constructor(path: string, cause: unknown) {
    super(`${path} was replaced, but the directory fsync failed: ${(cause as Error).message}`, { cause });
    this.name = 'DurabilityUnconfirmedError';
  }
}

/**
 * Crash-safe file replacement: write a temp file next to the target, fsync
 * it, rename it over the target, then fsync the directory (POSIX) so the
 * rename itself survives a power loss. A crash at any point leaves either
 * the old or the new content, never a torn file. On failure up to the rename
 * the temp file is removed and the error is rethrown; the target is untouched.
 * After the rename, a failed directory fsync throws DurabilityUnconfirmedError.
 *
 * Callers report a state change as done only after this returns.
 */
export function writeFileDurable(path: string, data: string, mode = 0o600): void {
  const dir = dirname(path);
  const tmp = `${path}.tmp.${randomUUID()}`;
  try {
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const fd = openSync(tmp, 'wx', mode);
    try {
      writeFileSync(fd, data);
      fsyncSync(fd);
    } finally { closeSync(fd); }
    renameSync(tmp, path);
  } catch (err) {
    try { unlinkSync(tmp); } catch { /* nothing to clean up */ }
    throw err;
  }
  // Windows cannot fsync a directory handle (EPERM); there the file data
  // was already flushed above and the rename replaces the file atomically.
  if (process.platform === 'win32') return;
  try {
    const dirFd = openSync(dir, 'r');
    try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
  } catch (err) {
    throw new DurabilityUnconfirmedError(path, err);
  }
}

const TEMP_SUFFIX = /^\.tmp\.[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/**
 * Remove temp files that writeFileDurable left behind for `path` when the
 * process was killed mid-write. Call only while holding the writer lock:
 * otherwise this could delete another process's write in progress.
 */
export function removeLeftoverTempFiles(path: string): void {
  const dir = dirname(path);
  const name = basename(path);
  for (const file of readdirSync(dir)) {
    if (file.startsWith(name) && TEMP_SUFFIX.test(file.slice(name.length))) unlinkSync(join(dir, file));
  }
}
