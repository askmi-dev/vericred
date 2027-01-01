/**
 * #44: the revocation store is written atomically and durably, and a lost,
 * corrupt or foreign store is never silently replaced by a fresh empty list.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { existsSync, rmSync, mkdirSync, writeFileSync, readFileSync, copyFileSync, readdirSync } from 'fs';
import { spawn } from 'node:child_process';
import { jwtVerify } from 'jose';

const fsControl = vi.hoisted(() => ({ failRename: false, failDirFsync: false }));
vi.mock('fs', async (importOriginal) => {
  const real = await importOriginal<typeof import('fs')>();
  const renameSync: typeof real.renameSync = (from, to) => {
    if (fsControl.failRename) throw Object.assign(new Error('simulated crash before rename'), { code: 'EIO' });
    return real.renameSync(from, to);
  };
  const fsyncSync: typeof real.fsyncSync = (fd) => {
    if (fsControl.failDirFsync && real.fstatSync(fd).isDirectory()) {
      throw Object.assign(new Error('simulated directory fsync failure'), { code: 'EIO' });
    }
    return real.fsyncSync(fd);
  };
  return { ...real, default: { ...real, renameSync, fsyncSync }, renameSync, fsyncSync };
});

import {
  assignStatusIndex, revokeCredential, getListId, getIssuedCredentials,
  buildStatusListJWT, checkStatusListStore, StatusListUnavailableError,
} from '../statuslist.js';
import { getIssuerKeyPair } from '../../keys/manager.js';
import { statusAt } from './token-status-helpers.js';

const DATA_DIR = './data-test-statuslist-durability';
const STORE = `${DATA_DIR}/statuslist.json`;
const MARKER = `${DATA_DIR}/statuslist.marker.json`;

async function publishedLst(): Promise<string> {
  const { publicKey } = await getIssuerKeyPair();
  const { payload } = await jwtVerify(await buildStatusListJWT(), publicKey);
  return (payload.status_list as { lst: string }).lst;
}

describe('status list store durability (#44)', () => {
  beforeEach(() => {
    fsControl.failRename = false;
    fsControl.failDirFsync = false;
    process.env['DATA_DIR'] = DATA_DIR;
    rmSync(DATA_DIR, { recursive: true, force: true });
    mkdirSync(DATA_DIR, { recursive: true });
  });
  afterEach(() => {
    fsControl.failRename = false;
    fsControl.failDirFsync = false;
    rmSync(DATA_DIR, { recursive: true, force: true });
  });

  it('first boot creates the store and a marker holding the same list ID', () => {
    const listId = getListId();
    expect(JSON.parse(readFileSync(STORE, 'utf-8')).listId).toBe(listId);
    expect(JSON.parse(readFileSync(MARKER, 'utf-8')).listId).toBe(listId);
  });

  it('an existing installation without a marker is adopted, not reset', () => {
    writeFileSync(STORE, JSON.stringify({ listId: 'existing-list', format: 'token-status-list', issuedCredentials: [] }));
    expect(getListId()).toBe('existing-list');
    expect(JSON.parse(readFileSync(MARKER, 'utf-8')).listId).toBe('existing-list');
  });

  it('a lost store after first boot fails closed and does not create a new empty list', () => {
    assignStatusIndex('c1', 'a@example.com');
    rmSync(STORE);
    expect(() => getListId()).toThrow(StatusListUnavailableError);
    expect(() => assignStatusIndex('c2', 'a@example.com')).toThrow(/lost|missing/i);
    expect(existsSync(STORE)).toBe(false);
    expect(() => checkStatusListStore()).toThrow(StatusListUnavailableError);
  });

  it('a corrupt store fails closed and is preserved byte for byte', () => {
    assignStatusIndex('c1', 'a@example.com');
    writeFileSync(STORE, '{"listId": "half-writ');
    expect(() => getListId()).toThrow(/corrupt/i);
    expect(() => revokeCredential('c1')).toThrow(StatusListUnavailableError);
    expect(readFileSync(STORE, 'utf-8')).toBe('{"listId": "half-writ');
  });

  it('valid JSON with the wrong shape is treated as corrupt', () => {
    writeFileSync(STORE, JSON.stringify({ listId: 'x', issuedCredentials: 'nope' }));
    expect(() => getListId()).toThrow(/corrupt/i);
  });

  it('a corrupt marker fails closed', () => {
    getListId();
    writeFileSync(MARKER, 'not json');
    expect(() => getListId()).toThrow(/corrupt/i);
  });

  it('refuses a store whose list ID does not match the marker (wrong backup)', () => {
    getListId();
    writeFileSync(STORE, JSON.stringify({ listId: 'someone-elses-list', format: 'token-status-list', issuedCredentials: [] }));
    expect(() => getListId()).toThrow(/does not match/i);
  });

  it('a failed write is not reported as a revocation and leaves the old state on disk', () => {
    assignStatusIndex('c1', 'a@example.com');
    const before = readFileSync(STORE, 'utf-8');
    fsControl.failRename = true;
    expect(() => revokeCredential('c1')).toThrow(/persist/i);
    fsControl.failRename = false;
    expect(readFileSync(STORE, 'utf-8')).toBe(before);
    expect(getIssuedCredentials().find(c => c.credentialId === 'c1')?.revoked).toBe(false);
    expect(readdirSync(DATA_DIR).filter(f => f.includes('.tmp.'))).toEqual([]);
  });

  // Windows never fsyncs the directory, so this failure cannot occur there.
  it.skipIf(process.platform === 'win32')('a change that is on disk but not confirmed durable is not reported as undone', () => {
    assignStatusIndex('c1', 'a@example.com');
    fsControl.failDirFsync = true;
    let error: unknown;
    try { revokeCredential('c1'); } catch (e) { error = e; }
    fsControl.failDirFsync = false;
    expect(error).toBeInstanceOf(StatusListUnavailableError);
    expect((error as StatusListUnavailableError).reason).toBe('persist_unconfirmed');
    expect((error as Error).message).not.toMatch(/did not happen/);
    expect(getIssuedCredentials().find(c => c.credentialId === 'c1')?.revoked).toBe(true);
  });

  it('a leftover temp file from an interrupted write is ignored', () => {
    const listId = getListId();
    writeFileSync(`${STORE}.tmp.deadbeef`, '{"garbage":');
    expect(getListId()).toBe(listId);
  });

  it('a confirmed revocation survives a restart (fresh module instance)', async () => {
    assignStatusIndex('c1', 'a@example.com');
    expect(revokeCredential('c1')).toBe(true);
    vi.resetModules();
    const fresh = await import('../statuslist.js');
    expect(fresh.getIssuedCredentials().find(c => c.credentialId === 'c1')?.revoked).toBe(true);
  });

  it('restore from a backup keeps list ID, index mapping and revocations', async () => {
    const a = assignStatusIndex('a', 'a@example.com');
    const b = assignStatusIndex('b', 'b@example.com');
    assignStatusIndex('c', 'c@example.com');
    revokeCredential('b');
    const lstBefore = await publishedLst();
    const backup = `${DATA_DIR}/statuslist.backup.json`;
    copyFileSync(STORE, backup);

    rmSync(STORE); // the incident
    expect(() => getListId()).toThrow(StatusListUnavailableError);

    copyFileSync(backup, STORE); // documented restore: copy the backup back
    expect(getListId()).toBe(a.listId);
    const byId = Object.fromEntries(getIssuedCredentials().map(r => [r.credentialId, r]));
    expect(byId['a']!.statusIndex).toBe(a.statusIndex);
    expect(byId['b']!.revoked).toBe(true);
    const lstAfter = await publishedLst();
    expect(lstAfter).toBe(lstBefore);
    expect(statusAt(lstAfter, b.statusIndex)).toBe(1);
    expect(statusAt(lstAfter, a.statusIndex)).toBe(0);
  });

  it('a process killed mid-write leaves a readable store with every confirmed step', async () => {
    getListId();
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/revocation/__tests__/fixtures/statuslist-writer.ts'], {
      env: { ...process.env, DATA_DIR },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (d: Buffer) => { out += d.toString(); });
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`writer made no progress: ${out}`)), 20000);
      child.stdout.on('data', () => {
        if ((out.match(/^ok /gm) ?? []).length >= 40) { clearTimeout(timer); resolve(); }
      });
    });
    child.kill('SIGKILL');
    await new Promise(r => child.once('exit', r));

    const confirmed = (out.match(/^ok (\d+)$/gm) ?? []).map(l => Number(l.slice(3)));
    const records = getIssuedCredentials(); // throws if the store were torn
    const byId = new Map(records.map(r => [r.credentialId, r]));
    for (const i of confirmed) {
      expect(byId.has(`kill-${i}`)).toBe(true);
      expect(byId.get(`kill-${i}`)!.revoked).toBe(i % 2 === 0);
    }
  }, 30000);
});
