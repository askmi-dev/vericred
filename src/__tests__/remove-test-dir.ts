import { rmSync } from 'fs';

/**
 * Removes a test data directory after a test file ran an in-process server.
 *
 * The server holds its writer locks (offer-state.lock, statuslist.lock) open
 * until the test process exits. POSIX lets that file be unlinked; Windows refuses
 * with EBUSY/EPERM while the handle is open. Only that case is tolerated, and
 * only on Windows: the directory stays behind in the CI workspace. Every other
 * error is rethrown.
 */
export function removeTestDir(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (process.platform === 'win32' && (code === 'EBUSY' || code === 'EPERM')) return;
    throw err;
  }
}
