import { openSync, closeSync, constants as fsConstants } from 'fs';

type FlockSync = (fd: number, flags: 'exnb') => void;

/**
 * fs-ext is a native optional dependency, needed only where flock exists
 * (not on Windows). ESM dynamic import, resolved once at module load; on
 * Linux/macOS a missing or broken module is kept as the error and makes
 * acquireWriterLock fail closed instead of running without a writer lock.
 */
const fsExt: { flockSync: FlockSync } | { error: unknown } | null =
  process.platform === 'win32'
    ? null
    : await import('fs-ext').then(
        (m: { flockSync?: FlockSync; default?: { flockSync?: FlockSync } }) => {
          const flockSync = m.flockSync ?? m.default?.flockSync;
          return flockSync ? { flockSync } : { error: new Error('fs-ext does not export flockSync') };
        },
        (error: unknown) => ({ error }),
      );

/** libuv's UV_FS_O_EXLOCK on Windows (uv/win.h): open with share mode 0. */
const UV_FS_O_EXLOCK_WIN = 0x10000000;

/**
 * Take an exclusive, non-blocking, OS-held lock on `lockPath` and return the
 * file descriptor that owns it. Throws if another process holds the lock or
 * locking is unavailable. Closing the descriptor or process death releases
 * the lock, so no stale-lock reclaim is needed. Never unlink the lock file:
 * another writer may already have opened this inode.
 */
export function acquireWriterLock(lockPath: string): number {
  if (process.platform === 'win32') {
    // flock is not available on Windows (fs-ext returns EINVAL). Opening
    // with libuv's UV_FS_O_EXLOCK uses share mode 0: any second open of
    // the lock file fails (EBUSY) until this handle closes.
    // Node does not export the constant; libuv defines it in uv/win.h.
    const exlock = (fsConstants as Record<string, number | undefined>)['UV_FS_O_EXLOCK'] ?? UV_FS_O_EXLOCK_WIN;
    return openSync(lockPath, fsConstants.O_RDWR | fsConstants.O_CREAT | exlock, 0o600);
  }

  // fs-ext missing or broken on Linux/macOS: fail closed.
  if (!fsExt || 'error' in fsExt) throw fsExt ? fsExt.error : new Error('fs-ext unavailable');
  const fd = openSync(lockPath, 'a', 0o600);
  try {
    fsExt.flockSync(fd, 'exnb');
    return fd;
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}
