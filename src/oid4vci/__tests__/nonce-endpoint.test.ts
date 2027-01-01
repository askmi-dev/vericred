/**
 * Authorization server metadata and Nonce Endpoint over HTTP.
 *
 * Regression for the walt.id Wallet API 2 1.3.3 run of 2027-01-01: a wallet
 * that reads the token endpoint from /.well-known/oauth-authorization-server
 * and the c_nonce from nonce_endpoint (never from the token response) could
 * not receive a credential.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { mkdirSync, rmSync, writeFileSync } from 'fs';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { loadSecrets } from '../../config/secrets.js';
import { removeTestDir } from '../../__tests__/remove-test-dir.js';

const tempDir = './src/oid4vci/__tests__/temp-data-nonce-endpoint';
const PORT = '3561';
const BASE = `http://localhost:${PORT}`;
const GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';

const post = (path: string, body?: unknown, token?: string) => fetch(`${BASE}${path}`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
});
const json = async (r: Response) => await r.json() as Record<string, any>;

async function mintToken(): Promise<{ token: string; cNonce: string }> {
  const offer = await json(await post('/offer', { holderId: 'nonce-holder-01' }, loadSecrets().adminApiKey));
  const res = await json(await post('/token', {
    grant_type: GRANT, 'pre-authorized_code': offer.offer.grants[GRANT]['pre-authorized_code'],
  }));
  return { token: res.access_token, cNonce: res.c_nonce };
}
const fetchNonce = async () => (await json(await post('/nonce'))).c_nonce as string;

async function proof(nonce?: string): Promise<string> {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  return new SignJWT(nonce === undefined ? {} : { nonce })
    .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk: await exportJWK(publicKey) })
    .setAudience(BASE).setIssuedAt().sign(privateKey);
}
const request = (token: string, ...jwts: string[]) =>
  post('/credentials', { credential_configuration_id: 'AgeCredential', proofs: { jwt: jwts } }, token);

describe('authorization server metadata and nonce endpoint', () => {
  beforeAll(async () => {
    rmSync(tempDir, { recursive: true, force: true });
    mkdirSync(tempDir, { recursive: true });
    writeFileSync(`${tempDir}/holders.json`, JSON.stringify([
      { id: 'nonce-holder-01', email: 'nonce@example.com', dateOfBirth: '1990-01-01' },
    ]));
    writeFileSync(`${tempDir}/vericred.config.json`, JSON.stringify({
      issuer: { name: 'Nonce Test', url: BASE, did: `did:web:localhost%3A${PORT}` },
      credential: { type: 'AgeCredential', expiresInDays: 30 },
      templateOptions: { ageThresholds: [18, 21], jurisdiction: 'EU' },
      dataSource: { type: 'json', path: `${tempDir}/holders.json` },
      fieldMappings: { dateOfBirth: 'dateOfBirth' },
    }));
    process.env['DATA_DIR'] = tempDir;
    process.env['PORT'] = PORT;
    process.env['ISSUER_URL'] = BASE;
    delete process.env['DEMO_MODE'];
    await import('../../server.js');
    await vi.waitFor(async () => expect((await fetch(`${BASE}/health`)).status).toBe(200), 10000);
  }, 30000);

  afterAll(() => {
    for (const k of ['DATA_DIR', 'PORT', 'ISSUER_URL']) delete process.env[k];
    removeTestDir(tempDir);
  });

  it('publishes authorization server metadata that matches what /token does', async () => {
    const res = await fetch(`${BASE}/.well-known/oauth-authorization-server`);
    expect(res.status).toBe(200);
    expect(await json(res)).toEqual({
      issuer: BASE,
      token_endpoint: `${BASE}/token`,
      grant_types_supported: [GRANT],
      token_endpoint_auth_methods_supported: ['none'],
      'pre-authorized_grant_anonymous_access_supported': true,
    });
  });

  it('advertises the nonce endpoint, which answers uncacheable fresh nonces without auth', async () => {
    const meta = await json(await fetch(`${BASE}/.well-known/openid-credential-issuer`));
    expect(meta.nonce_endpoint).toBe(`${BASE}/nonce`);
    const res = await post('/nonce');
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toContain('no-store');
    const { c_nonce } = await json(res);
    expect(c_nonce).toBeTruthy();
    expect(await fetchNonce()).not.toBe(c_nonce);
  });

  it('issues for a proof that uses only the nonce endpoint', async () => {
    const { token } = await mintToken();
    const res = await request(token, await proof(await fetchNonce()));
    expect(res.status).toBe(200);
    expect((await json(res)).credentials).toHaveLength(1);
  });

  it('issues a batch under one endpoint nonce', async () => {
    const { token } = await mintToken();
    const n = await fetchNonce();
    const res = await request(token, await proof(n), await proof(n));
    expect(res.status).toBe(200);
    expect((await json(res)).credentials).toHaveLength(2);
  });

  it('still accepts the c_nonce from the token response (drafts up to 13)', async () => {
    const { token, cNonce } = await mintToken();
    expect((await request(token, await proof(cNonce))).status).toBe(200);
  });

  it('rejects a replayed endpoint nonce, for the same and for another access token', async () => {
    const a = await mintToken();
    const b = await mintToken();
    const jwt = await proof(await fetchNonce());
    expect((await request(a.token, jwt)).status).toBe(200);
    for (const t of [a.token, b.token]) {
      const res = await request(t, jwt);
      expect(res.status).toBe(400);
      expect((await json(res)).error).toBe('invalid_nonce');
    }
  });

  it('issues once when the same proof arrives concurrently', async () => {
    const a = await mintToken();
    const b = await mintToken();
    const jwt = await proof(await fetchNonce());
    const res = await Promise.all([request(a.token, jwt), request(b.token, jwt)]);
    expect(res.map(r => r.status).sort()).toEqual([200, 400]);
  });

  it('rejects forged, mixed and missing nonces', async () => {
    const { token } = await mintToken();
    const n = await fetchNonce();
    const forged = n.slice(0, -2) + (n.endsWith('AA') ? 'BB' : 'AA');
    for (const jwts of [[await proof(forged)], [await proof(n), await proof(await fetchNonce())], [await proof()]]) {
      const res = await request(token, ...jwts);
      expect(res.status).toBe(400);
      expect(['invalid_nonce', 'invalid_proof']).toContain((await json(res)).error);
    }
    // None of the refusals consumed the valid nonce.
    expect((await request(token, await proof(n))).status).toBe(200);
  });
});

describe('endpoint nonce lifetime', () => {
  it('expires after five minutes and is invalid in another process', async () => {
    const m = await import('../nonce.js');
    const now = Date.now();
    const n = m.issueNonce(now);
    expect(m.isUsableNonce(n, now + 299_000)).toBe(true);
    expect(m.isUsableNonce(n, now + 300_001)).toBe(false);
    vi.resetModules();
    const restarted = await import('../nonce.js');
    expect(restarted.isUsableNonce(n, now)).toBe(false);
  });

  it('consumes once', async () => {
    const m = await import('../nonce.js');
    const n = m.issueNonce();
    expect(m.consumeNonce(n)).toBe(true);
    expect(m.consumeNonce(n)).toBe(false);
  });
});
