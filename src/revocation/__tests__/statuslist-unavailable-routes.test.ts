/**
 * #44: when the revocation store becomes untrustworthy while the server runs,
 * revocation and issuance answer with an explicit error, never with success.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync, writeFileSync, readFileSync, rmSync } from 'fs';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { loadSecrets } from '../../config/secrets.js';
import { removeTestDir } from '../../__tests__/remove-test-dir.js';

const PORT = 3544;
const SERVER = `http://localhost:${PORT}`;
const tempDir = './src/revocation/__tests__/temp-data-sl-unavailable';
const store = `${tempDir}/statuslist.json`;

describe('routes fail closed on an untrustworthy revocation store (#44)', () => {
  let adminKey: string;
  let goodStore: string;

  beforeAll(async () => {
    rmSync(tempDir, { recursive: true, force: true });
    mkdirSync(tempDir, { recursive: true });
    writeFileSync(`${tempDir}/holders.json`, JSON.stringify([
      { id: 'sl-holder', email: 'sl@example.com', firstName: 'S', lastName: 'L', dateOfBirth: '1990-01-01' },
    ]));
    process.env['DATA_DIR'] = tempDir;
    process.env['PORT'] = String(PORT);
    process.env['ISSUER_URL'] = SERVER;
    process.env['ENABLE_HOSTED_VERIFIER'] = 'false';
    adminKey = loadSecrets().adminApiKey;
    await import('../../server.js');
    await new Promise(r => setTimeout(r, 500));
    goodStore = readFileSync(store, 'utf-8'); // created by the startup check
  }, 30000);

  afterAll(() => removeTestDir(tempDir));

  it('the startup check created the store and its marker', () => {
    expect(JSON.parse(goodStore).listId).toBe(JSON.parse(readFileSync(`${tempDir}/statuslist.marker.json`, 'utf-8')).listId);
  });

  for (const path of ['/admin/revoke', '/admin/api/credentials/urn:uuid:x/revoke']) {
    it(`POST ${path} answers 503 without success when the store is corrupt`, async () => {
      writeFileSync(store, '{"torn');
      try {
        const res = await fetch(`${SERVER}${path}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminKey}` },
          body: JSON.stringify({ credentialId: 'urn:uuid:x' }),
        });
        expect(res.status).toBe(503);
        const body = await res.json() as Record<string, unknown>;
        expect(body['success']).not.toBe(true);
        expect(body['error']).toBe('revocation store unavailable');
        expect(readFileSync(store, 'utf-8')).toBe('{"torn'); // preserved
      } finally {
        writeFileSync(store, goodStore);
      }
    });
  }

  it('GET /admin/api/credentials answers 503 instead of an empty list', async () => {
    rmSync(store);
    try {
      const res = await fetch(`${SERVER}/admin/api/credentials`, { headers: { Authorization: `Bearer ${adminKey}` } });
      expect(res.status).toBe(503);
    } finally {
      writeFileSync(store, goodStore);
    }
  });

  it('POST /credentials answers 503 and returns no credential when the store is lost', async () => {
    const offerRes = await fetch(`${SERVER}/offer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminKey}` },
      body: JSON.stringify({ holderId: 'sl-holder', credentialType: 'AgeCredential' }),
    });
    expect(offerRes.status).toBe(200);
    const offer = (await offerRes.json() as any).offer;
    const code = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
    const tokenRes = await fetch(`${SERVER}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', 'pre-authorized_code': code }),
    });
    const { access_token, c_nonce } = await tokenRes.json() as any;
    const keys = await generateKeyPair('ES256');
    const proof = await new SignJWT({ aud: SERVER, iat: Math.floor(Date.now() / 1000), nonce: c_nonce })
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: await exportJWK(keys.publicKey) })
      .sign(keys.privateKey);

    rmSync(store);
    try {
      const res = await fetch(`${SERVER}/credentials`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${access_token}` },
        body: JSON.stringify({ format: 'dc+sd-jwt', proof: { proof_type: 'jwt', jwt: proof } }),
      });
      expect(res.status).toBe(503);
      const body = await res.json() as Record<string, unknown>;
      expect(body['credential']).toBeUndefined();
      expect(body['credentials']).toBeUndefined();
      expect(body['error_description']).toBe('revocation store unavailable');
    } finally {
      writeFileSync(store, goodStore);
    }
  });
});
