/**
 * #44: only one process may use a revocation store, in every offer-store mode
 * and wherever DATA_DIR comes from. Starts real server processes: the lock is
 * held by the OS per process, so an in-process test would not prove it.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { removeTestDir } from '../../__tests__/remove-test-dir.js';

const TSX = pathToFileURL(resolve('node_modules/tsx/dist/loader.mjs')).href;
const SERVER = resolve('src/server.ts');
const LOCK_REFUSED = /exclusive revocation-store writer lock/;

interface Gateway { child: ChildProcess; logs: string; exitCode: number | null; ready: boolean }

const gateways: Gateway[] = [];
const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'vericred-writer-lock-'));
  dirs.push(dir);
  return dir;
}

async function freePort(): Promise<number> {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;
  server.close();
  await once(server, 'close');
  return port;
}

/** Resolves once the gateway answers /health or has exited. */
async function start(env: Record<string, string>, cwd = process.cwd()): Promise<Gateway> {
  const port = await freePort();
  const inherited = { ...process.env };
  for (const key of ['DATA_DIR', 'OFFER_STORE', 'DEMO_MODE', 'VITEST']) delete inherited[key];
  const child = spawn(process.execPath, ['--import', TSX, SERVER], {
    cwd,
    env: {
      ...inherited, NODE_ENV: 'production', PORT: String(port),
      ADMIN_API_KEY: 'synthetic-admin-key', PSEUDO_SECRET: 'synthetic-pseudonym-key', ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const gateway: Gateway = { child, logs: '', exitCode: null, ready: false };
  gateways.push(gateway);
  child.stdout!.on('data', (d: Buffer) => { gateway.logs += d.toString(); });
  child.stderr!.on('data', (d: Buffer) => { gateway.logs += d.toString(); });
  const closed = once(child, 'close').then(([code]) => { gateway.exitCode = code as number | null; return true; });
  for (let i = 0; i < 200; i++) {
    if (await Promise.race([closed, delay(100, false)])) return gateway;
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(500) });
      if (res.ok) { gateway.ready = true; return gateway; }
    } catch { /* not listening yet */ }
  }
  throw new Error(`Gateway neither became ready nor exited: ${gateway.logs}`);
}

async function kill(gateway: Gateway): Promise<void> {
  if (gateway.child.exitCode !== null || gateway.child.signalCode !== null) return;
  const exited = once(gateway.child, 'exit');
  gateway.child.kill('SIGKILL');
  await exited;
}

describe('revocation store writer lock (#44)', () => {
  afterEach(async () => {
    for (const gateway of gateways.splice(0)) await kill(gateway);
    for (const dir of dirs.splice(0)) removeTestDir(dir);
  });

  it('refuses a second process with OFFER_STORE=memory until the first one is gone', async () => {
    const env = { DATA_DIR: tempDir(), OFFER_STORE: 'memory' };
    const first = await start(env);
    expect(first.ready, first.logs).toBe(true);

    const second = await start(env);
    expect(second.ready).toBe(false);
    expect(second.exitCode).toBe(1);
    expect(second.logs).toMatch(LOCK_REFUSED);

    await kill(first); // SIGKILL: the OS must release the lock, no cleanup runs
    const third = await start(env);
    expect(third.ready, third.logs).toBe(true);
  }, 60000);

  it('refuses a second process in demo mode', async () => {
    const env = { DATA_DIR: tempDir(), DEMO_MODE: 'true', NODE_ENV: 'development' };
    const first = await start(env);
    expect(first.ready, first.logs).toBe(true);
    const second = await start(env);
    expect(second.exitCode).toBe(1);
    expect(second.logs).toMatch(LOCK_REFUSED);
  }, 60000);

  it('refuses a second process from another working directory when only .env sets DATA_DIR', async () => {
    const dataDir = tempDir();
    const cwds = [tempDir(), tempDir()];
    for (const cwd of cwds) writeFileSync(join(cwd, '.env'), `DATA_DIR='${dataDir}'\nOFFER_STORE=file\n`);
    const first = await start({}, cwds[0]);
    expect(first.ready, first.logs).toBe(true);
    const second = await start({}, cwds[1]);
    expect(second.exitCode).toBe(1);
    expect(second.logs).toMatch(LOCK_REFUSED);
  }, 60000);

  describe('temp files left by an interrupted write (they hold holder emails)', () => {
    const leftovers = [
      'statuslist.json.tmp.0b7e8f0e-5c1b-4a51-9a53-0d6a3a1c2b3d',
      'statuslist.marker.json.tmp.1c8f9a1f-6d2c-4b62-8b64-1e7b4b2d3c4e',
    ];
    const tempFiles = (dir: string) => readdirSync(dir).filter(f => f.includes('.tmp.')).sort();

    it('are removed at startup once the store is known to be good', async () => {
      const dir = tempDir();
      for (const f of leftovers) writeFileSync(join(dir, f), '{"half":');
      writeFileSync(join(dir, 'statuslist.json.tmp.operator-copy'), 'not ours');
      const gateway = await start({ DATA_DIR: dir, OFFER_STORE: 'memory' });
      expect(gateway.ready, gateway.logs).toBe(true);
      expect(tempFiles(dir)).toEqual(['statuslist.json.tmp.operator-copy']);
    }, 60000);

    it('are kept for diagnosis when the store is lost', async () => {
      const dir = tempDir();
      const env = { DATA_DIR: dir, OFFER_STORE: 'memory' };
      await kill(await start(env));
      rmSync(join(dir, 'statuslist.json'));
      for (const f of leftovers) writeFileSync(join(dir, f), '{"half":');
      const gateway = await start(env);
      expect(gateway.exitCode).toBe(1);
      expect(tempFiles(dir)).toEqual(leftovers);
    }, 60000);
  });
});
