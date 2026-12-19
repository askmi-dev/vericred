import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import express from 'express';
import type { Server } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPair, exportJWK, SignJWT, importJWK, compactVerify, decodeProtectedHeader, decodeJwt } from 'jose';
import type { JWK, KeyLike } from 'jose';
import { createHash, randomBytes } from 'node:crypto';
import { SdJwtVcInstance } from '@sd-jwt/sd-jwt-vc';

const PORT = 3541;
const SERVER = `http://localhost:${PORT}`;
const VERIFIER_AUD = 'https://verifier.example.org';

/** Verify a compact JWS with a given key; false on any failure. */
async function verifySig(key: KeyLike | Uint8Array, data: string, sig: string): Promise<boolean> {
  try {
    await compactVerify(`${data}.${sig}`, key, { algorithms: ['ES256'] });
    return true;
  } catch {
    return false;
  }
}

/** Independent verifier: issuer key is trusted out of band, holder key comes only from cnf. */
async function makeVerifier(issuerPublicKey: KeyLike) {
  return new SdJwtVcInstance({
    hasher: (data, alg) => {
      expect(alg).toBe('sha-256');
      return new Uint8Array(createHash('sha256').update(typeof data === 'string' ? data : Buffer.from(data)).digest());
    },
    verifier: (data, sig) => verifySig(issuerPublicKey, data, sig),
    kbVerifier: async (data, sig, payload) => {
      const jwk = (payload as { cnf?: { jwk?: JWK } }).cnf?.jwk;
      if (!jwk) return false; // no embedded key -> key binding cannot be verified
      return verifySig(await importJWK(jwk, 'ES256') as KeyLike, data, sig);
    },
    statusListFetcher: async (uri: string) => {
      if (new URL(uri).origin !== SERVER) throw new Error('Not the fixture server');
      const res = await fetch(uri, { redirect: 'error' });
      if (!res.ok) throw new Error(`status list ${res.status}`);
      return res.text();
    },
  });
}

/** Holder side: present all disclosures with a KB-JWT signed by `signer`. */
async function present(
  credential: string,
  signer: KeyLike,
  opts: { aud?: string; nonce?: string; sdHash?: string } = {},
): Promise<string> {
  const sdJwt = credential.endsWith('~') ? credential : `${credential}~`;
  const sdHash = opts.sdHash ?? createHash('sha256').update(sdJwt).digest('base64url');
  const kb = await new SignJWT({
    aud: opts.aud ?? VERIFIER_AUD,
    nonce: opts.nonce ?? 'presentation-nonce-1',
    iat: Math.floor(Date.now() / 1000),
    sd_hash: sdHash,
  }).setProtectedHeader({ alg: 'ES256', typ: 'kb+jwt' }).sign(signer);
  return sdJwt + kb;
}

describe.skipIf(!process.env['MITCH_CHECKOUT'])('paired VeriCred and miTch status-list comparison', () => {
  let holder: { privateKey: KeyLike; publicKey: KeyLike };
  let holderPublicJwk: JWK;
  let credential: string;
  let verifier: SdJwtVcInstance;
  let issuerPublicJwk: JWK;
  let dir: string | undefined;
  let server: Server | undefined;
  afterAll(async () => {
    if (server) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    if (dir) rmSync(dir, { recursive: true, force: true });
    vi.unstubAllEnvs();
  });

  const verifyOpts = {
    keyBindingNonce: 'presentation-nonce-1',
    expectedKeyBindingAudience: VERIFIER_AUD,
    allowedIssuerAlgorithms: ['ES256'],
    allowedKeyBindingAlgorithms: ['ES256'],
    expectedVct: `urn:vericred:localhost%3A${PORT}:AgeCredential`,
  };

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'vericred-paired-'));
    writeFileSync(`${dir}/holders.json`, JSON.stringify([
      { id: 'profile-holder', email: 'profile@example.test', dateOfBirth: '2000-01-01', firstName: 'P', lastName: 'H' },
    ]));
    vi.stubEnv('DATA_DIR', dir);
    vi.stubEnv('ISSUER_URL', SERVER);
    vi.stubEnv('PORT', String(PORT));
    vi.stubEnv('ENABLE_HOSTED_VERIFIER', 'false');
    vi.stubEnv('KEY_PROVIDER', 'file');
    vi.stubEnv('ADMIN_API_KEY', randomBytes(24).toString('base64url'));
    vi.stubEnv('PSEUDO_SECRET', randomBytes(32).toString('hex'));

    holder = await generateKeyPair('ES256');
    holderPublicJwk = await exportJWK(holder.publicKey);

    const originalListen = express.application.listen;
    const listen = vi.spyOn(express.application, 'listen').mockImplementation(function (this: unknown, ...args: unknown[]) {
      server = Reflect.apply(originalListen, this, [args[0], 'localhost', args.at(-1)]) as Server;
      return server;
    });
    try {
      await import('../../server.js');
      if (!server) throw new Error('Fixture server did not start');
      if (!server.listening) {
        await new Promise<void>((resolve, reject) => {
          server!.once('listening', resolve);
          server!.once('error', reject);
        });
      }
    } finally { listen.mockRestore(); }

    const { loadSecrets } = await import('../../config/secrets.js');
    const { getIssuerKeyPair } = await import('../../keys/manager.js');
    const adminKey = loadSecrets().adminApiKey;
    const offerRes = await fetch(`${SERVER}/offer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminKey}` },
      body: JSON.stringify({ holderId: 'profile-holder', credentialType: 'AgeCredential' }),
    });
    const offer = await offerRes.json() as any;
    expect(offerRes.status).toBe(200);
    const code = offer.offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
    const token = await (await fetch(`${SERVER}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', 'pre-authorized_code': code }),
    })).json() as any;
    const proof = await new SignJWT({ aud: SERVER, iat: Math.floor(Date.now() / 1000), nonce: token.c_nonce })
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: holderPublicJwk })
      .sign(holder.privateKey);
    const res = await fetch(`${SERVER}/credentials`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token.access_token}` },
      body: JSON.stringify({ format: 'dc+sd-jwt', proof: { proof_type: 'jwt', jwt: proof } }),
    });
    expect(res.status).toBe(200);
    credential = (await res.json() as any).credential;

    const issuerKey = (await getIssuerKeyPair()).publicKey;
    issuerPublicJwk = await exportJWK(issuerKey);
    verifier = await makeVerifier(issuerKey);
  });

  it('checks one synthetic credential before and after a normal revocation through both readers', async () => {
    const { iss, jti, status } = decodeJwt(credential.split('~')[0]!) as {
      iss: string;
      jti: string;
      status: { status_list: { idx: number; uri: string } };
    };
    expect(new URL(status.status_list.uri).origin).toBe(SERVER);
    const miTch = process.env['MITCH_CHECKOUT'];
    if (!miTch) throw new Error('MITCH_CHECKOUT is required');
    const readMiTch = () => new Promise<unknown>((resolve, reject) => {
      const child = spawn(process.execPath, [
        '--experimental-transform-types', 'scripts/paired-mitch-status.mjs', miTch,
      ], { stdio: ['pipe', 'pipe', 'inherit'], timeout: 5000 });
      let out = '';
      child.stdout.setEncoding('utf8').on('data', (data) => { out += data; });
      child.on('error', reject);
      child.on('close', (code) => {
        if (code !== 0) { reject(new Error('miTch status probe failed')); return; }
        try { resolve(JSON.parse(out)); } catch (error) { reject(error); }
      });
      child.stdin.end(JSON.stringify({ issuer: iss, status, publicJwk: issuerPublicJwk }));
    });
    const expected = {
      decision: 'DENY', reason: 'STATUS_SOURCE_UNAVAILABLE', revoked: false,
      calls: [{ method: 'GET', bodyAbsent: true }],
    };

    const { payload } = await verifier.verify(await present(credential, holder.privateKey), verifyOpts);
    expect(payload.age_over_18).toBe(true);
    expect(await readMiTch()).toEqual(expected);
    const { revokeCredential } = await import('../../revocation/statuslist.js');
    expect(revokeCredential(jti)).toBe(true);
    await expect(verifier.verify(await present(credential, holder.privateKey), verifyOpts)).rejects.toThrow(/status/i);
    expect(await readMiTch()).toEqual(expected);
    console.info('Paired synthetic status: reference VALID -> INVALID; miTch UNAVAILABLE -> UNAVAILABLE');
  });
});
