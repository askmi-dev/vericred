/**
 * SD-JWT VC output profile, checked by an independent verifier (issue #45).
 *
 * The verifier is @sd-jwt/sd-jwt-vc (OpenWallet Foundation, Apache-2.0), not
 * VeriCred code. It learns the holder key ONLY from the credential's `cnf`
 * claim, as a real verifier must (draft-ietf-oauth-sd-jwt-vc-11, `cnf`;
 * RFC 9901 key binding). It also reads the IETF Token Status List itself
 * (@owf/token-status-list), which gives #43 an independent end-to-end check:
 * issue -> valid -> revoke -> rejected.
 *
 * Profile: OID4VCI 1.0 Final, SD-JWT VC draft-11 (the version OID4VCI 1.0 cites).
 * See docs/SD_JWT_VC_PROFILE.md.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { generateKeyPair, exportJWK, SignJWT, importJWK, compactVerify, decodeProtectedHeader, decodeJwt } from 'jose';
import type { JWK, KeyLike } from 'jose';
import { createHash } from 'crypto';
import { mkdirSync, existsSync, writeFileSync, rmSync } from 'fs';
import { SdJwtVcInstance } from '@sd-jwt/sd-jwt-vc';
import { loadSecrets } from '../../config/secrets.js';
import { getIssuerKeyPair } from '../../keys/manager.js';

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
      const res = await fetch(uri);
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

describe('SD-JWT VC output profile (independent verifier)', () => {
  let holder: { privateKey: KeyLike; publicKey: KeyLike };
  let holderPublicJwk: JWK;
  let credential: string;
  let verifier: SdJwtVcInstance;

  const verifyOpts = {
    keyBindingNonce: 'presentation-nonce-1',
    expectedKeyBindingAudience: VERIFIER_AUD,
    allowedIssuerAlgorithms: ['ES256'],
    allowedKeyBindingAlgorithms: ['ES256'],
    expectedVct: `urn:vericred:localhost%3A${PORT}:AgeCredential`,
  };

  beforeAll(async () => {
    const dir = './src/oid4vci/__tests__/temp-data-sdjwt-profile';
    if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    writeFileSync(`${dir}/holders.json`, JSON.stringify([
      { id: 'profile-holder', email: 'profile@example.com', dateOfBirth: '2000-01-01', firstName: 'P', lastName: 'H' },
    ]));
    process.env['DATA_DIR'] = dir;
    process.env['ISSUER_URL'] = SERVER;
    process.env['PORT'] = String(PORT);
    process.env['ENABLE_HOSTED_VERIFIER'] = 'false';

    holder = await generateKeyPair('ES256');
    holderPublicJwk = await exportJWK(holder.publicKey);
    // A careless wallet that also sends its private scalar must not get it published.
    const leakyJwk = { ...holderPublicJwk, d: (await exportJWK(holder.privateKey)).d };

    await import('../../server.js');
    await new Promise(r => setTimeout(r, 500));

    const adminKey = loadSecrets().adminApiKey;
    const offerRes = await fetch(`${SERVER}/offer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminKey}` },
      body: JSON.stringify({ holderId: 'profile-holder', credentialType: 'AgeCredential' }),
    });
    const offer = await offerRes.json() as any;
    expect({ status: offerRes.status, offer }).toMatchObject({ status: 200 });
    const code = offer.offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
    const token = await (await fetch(`${SERVER}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', 'pre-authorized_code': code }),
    })).json() as any;
    const proof = await new SignJWT({ aud: SERVER, iat: Math.floor(Date.now() / 1000), nonce: token.c_nonce })
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: leakyJwk })
      .sign(holder.privateKey);
    const res = await fetch(`${SERVER}/credentials`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token.access_token}` },
      body: JSON.stringify({ format: 'dc+sd-jwt', proof: { proof_type: 'jwt', jwt: proof } }),
    });
    expect(res.status).toBe(200);
    credential = (await res.json() as any).credential;

    verifier = await makeVerifier((await getIssuerKeyPair()).publicKey);
  });

  it('signs with typ dc+sd-jwt and binds the holder via cnf.jwk with public members only', () => {
    const issuerJwt = credential.split('~')[0]!;
    expect(decodeProtectedHeader(issuerJwt).typ).toBe('dc+sd-jwt');
    const payload = decodeJwt(issuerJwt) as { cnf?: Record<string, unknown> };
    expect(payload.cnf).toEqual({
      jwk: { kty: 'EC', crv: 'P-256', x: holderPublicJwk.x, y: holderPublicJwk.y },
    });
  });

  it('uses a URN vct that matches the issuer metadata, separate from the configuration ID', async () => {
    const { vct } = decodeJwt(credential.split('~')[0]!) as { vct: string };
    expect(vct).toBe(`urn:vericred:localhost%3A${PORT}:AgeCredential`);
    const meta = await (await fetch(`${SERVER}/.well-known/openid-credential-issuer`)).json() as any;
    expect(meta.credential_configurations_supported.AgeCredential.vct).toBe(vct);
  });

  it('verifies end to end: issuer signature, disclosures, key binding from cnf, status VALID', async () => {
    const { payload, kb } = await verifier.verify(await present(credential, holder.privateKey), verifyOpts);
    expect(payload.age_over_18).toBe(true);
    expect(kb?.payload.aud).toBe(VERIFIER_AUD);
  });

  it('rejects a KB-JWT signed by a different key', async () => {
    const other = await generateKeyPair('ES256');
    await expect(verifier.verify(await present(credential, other.privateKey), verifyOpts)).rejects.toThrow();
  });

  it('rejects a KB-JWT for another audience', async () => {
    await expect(verifier.verify(await present(credential, holder.privateKey, { aud: 'https://evil.example' }), verifyOpts))
      .rejects.toThrow(/audience/i);
  });

  it('rejects a replayed KB-JWT with a different nonce', async () => {
    await expect(verifier.verify(await present(credential, holder.privateKey, { nonce: 'old-nonce' }), verifyOpts))
      .rejects.toThrow(/nonce/i);
  });

  it('rejects a KB-JWT whose sd_hash does not cover the presented SD-JWT', async () => {
    const wrong = createHash('sha256').update('something else').digest('base64url');
    await expect(verifier.verify(await present(credential, holder.privateKey, { sdHash: wrong }), verifyOpts))
      .rejects.toThrow(/sd_hash/i);
  });

  it('is rejected via the Token Status List once revoked (#43)', async () => {
    // Imported late: config/loader reads DATA_DIR once at module load.
    const { revokeCredential } = await import('../../revocation/statuslist.js');
    const { jti } = decodeJwt(credential.split('~')[0]!) as { jti: string };
    expect(revokeCredential(jti)).toBe(true);
    await expect(verifier.verify(await present(credential, holder.privateKey), verifyOpts)).rejects.toThrow();
  });
});
