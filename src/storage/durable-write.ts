import { existsSync, mkdirSync, openSync, writeFileSync, fsyncSync, closeSync, renameSync, unlinkSync } from 'fs';
import { dirname } from 'path';
import { randomUUID } from 'crypto';

/**
 * Crash-safe file replacement: write a temp file next to the target, fsync
 * it, rename it over the target, then fsync the directory (POSIX) so the
 * rename itself survives a power loss. A crash at any point leaves either
 * the old or the new content, never a torn file. On failure the temp file
 * is removed and the error is rethrown; the target is untouched.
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
    // Windows cannot fsync a directory handle (EPERM); there the file data
    // was already flushed above and the rename replaces the file atomically.
    if (process.platform !== 'win32') {
      const dirFd = openSync(dir, 'r');
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    }
  } catch (err) {
    try { unlinkSync(tmp); } catch { /* nothing to clean up */ }
    throw err;
  }
}
