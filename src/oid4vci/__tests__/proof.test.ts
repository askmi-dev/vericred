/**
 * Holder Proof Verification Tests
 *
 * Tests:
 *  - Valid proof passes
 *  - Wrong typ rejected
 *  - Missing jwk rejected
 *  - Wrong audience rejected
 *  - Stale iat rejected
 *  - Wrong nonce rejected
 *  - Invalid signature rejected
 *  - JWT payload contains cnf.jwk after issuance
 *  - Missing proof fails outside DEMO_MODE
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { generateKeyPair, exportJWK, SignJWT, calculateJwkThumbprint } from 'jose';
import type { KeyLike } from 'jose';
import {
  verifyHolderProofJwt, ProofVerificationError, publicHolderJwk, PROOF_SIGNING_ALGS, MAX_PROOF_CLOCK_SKEW_SECONDS,
} from '../proof.js';

const ISSUER_URL = 'http://localhost:3100';

async function makeProofJwt(opts: {
  alg?: string;
  typ?: string;
  audience?: string;
  nonce?: string;
  iatOffset?: number; // seconds from now
  includeJwk?: boolean;
  privateKey?: KeyLike;
  publicKey?: KeyLike;
  /** Extra members merged into the header jwk (e.g. a leaked private `d`). */
  extraJwk?: Record<string, unknown>;
}): Promise<{ jwt: string; thumbprint: string }> {
  const alg = opts.alg ?? 'ES256';
  const keys = opts.privateKey
    ? { privateKey: opts.privateKey as KeyLike, publicKey: opts.publicKey as KeyLike }
    : await generateKeyPair(alg);

  const publicJwk = await exportJWK(keys.publicKey);
  const thumbprint = await calculateJwkThumbprint(publicJwk, 'sha256');
  const iat = Math.floor(Date.now() / 1000) + (opts.iatOffset ?? 0);

  const jwt = await new SignJWT({ aud: opts.audience ?? ISSUER_URL, iat, nonce: opts.nonce ?? 'test-nonce' })
    .setProtectedHeader({
      alg,
      typ: opts.typ ?? 'openid4vci-proof+jwt',
      ...(opts.includeJwk !== false ? { jwk: { ...publicJwk, ...(opts.extraJwk ?? {}) } } : {}),
    })
    .sign(keys.privateKey);

  return { jwt, thumbprint };
}

describe('verifyHolderProofJwt — valid proof', () => {
  it('accepts a correctly formed proof and returns holderThumbprint', async () => {
    const { jwt, thumbprint } = await makeProofJwt({ nonce: 'abc123' });
    const result = await verifyHolderProofJwt(jwt, ISSUER_URL, 'abc123');
    expect(result.holderThumbprint).toBe(thumbprint);
    expect(result.jwk).toBeDefined();
  });

  it('thumbprint is deterministic for same key', async () => {
    const keys = await generateKeyPair('ES256');
    const { jwt } = await makeProofJwt({ privateKey: keys.privateKey, publicKey: keys.publicKey, nonce: 'n1' });
    const { jwt: jwt2 } = await makeProofJwt({ privateKey: keys.privateKey, publicKey: keys.publicKey, nonce: 'n1' });
    const r1 = await verifyHolderProofJwt(jwt, ISSUER_URL, 'n1');
    const r2 = await verifyHolderProofJwt(jwt2, ISSUER_URL, 'n1');
    expect(r1.holderThumbprint).toBe(r2.holderThumbprint);
  });
});

describe('verifyHolderProofJwt — typ check', () => {
  it('rejects wrong typ', async () => {
    const { jwt } = await makeProofJwt({ typ: 'JWT', nonce: 'n' });
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).rejects.toThrow('openid4vci-proof+jwt');
  });
});

describe('verifyHolderProofJwt — jwk check', () => {
  it('rejects proof without jwk in header', async () => {
    const { jwt } = await makeProofJwt({ includeJwk: false, nonce: 'n' });
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).rejects.toThrow('jwk');
  });
});

describe('verifyHolderProofJwt — audience check', () => {
  it('rejects wrong audience', async () => {
    const { jwt } = await makeProofJwt({ audience: 'https://evil.example.com', nonce: 'n' });
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).rejects.toBeInstanceOf(ProofVerificationError);
  });
});

describe('verifyHolderProofJwt — iat freshness', () => {
  it('rejects proof with iat > 5 minutes ago', async () => {
    const { jwt } = await makeProofJwt({ iatOffset: -310, nonce: 'n' }); // 310s ago
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).rejects.toThrow('too old');
  });

  it('accepts proof with iat just within 5 minutes', async () => {
    const { jwt } = await makeProofJwt({ iatOffset: -250, nonce: 'n' }); // 250s ago
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).resolves.toBeDefined();
  });
});

describe('verifyHolderProofJwt — nonce check', () => {
  it('rejects wrong nonce', async () => {
    const { jwt } = await makeProofJwt({ nonce: 'correct-nonce' });
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'wrong-nonce')).rejects.toThrow('nonce');
  });

  it('rejects proof without nonce', async () => {
    const keys = await generateKeyPair('ES256');
    const publicJwk = await exportJWK(keys.publicKey);
    const jwt = await new SignJWT({ aud: ISSUER_URL, iat: Math.floor(Date.now() / 1000) })
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: publicJwk })
      .sign(keys.privateKey);
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).rejects.toThrow('nonce');
  });
});

describe('verifyHolderProofJwt — signature check', () => {
  it('rejects proof signed with different key than header jwk', async () => {
    const keys1 = await generateKeyPair('ES256');
    const keys2 = await generateKeyPair('ES256');
    // Sign with keys1.privateKey but put keys2.publicKey in header
    const wrongJwk = await exportJWK(keys2.publicKey);
    const jwt = await new SignJWT({ aud: ISSUER_URL, iat: Math.floor(Date.now() / 1000), nonce: 'n' })
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: wrongJwk })
      .sign(keys1.privateKey);
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).rejects.toBeInstanceOf(ProofVerificationError);
  });
});

describe('ProofVerificationError', () => {
  it('carries a machine-readable code', async () => {
    const { jwt } = await makeProofJwt({ nonce: 'n1' });
    try {
      await verifyHolderProofJwt(jwt, ISSUER_URL, 'wrong');
    } catch (e) {
      expect(e).toBeInstanceOf(ProofVerificationError);
      expect((e as ProofVerificationError).code).toBe('invalid_nonce');
    }
  });
});

describe('verifyHolderProofJwt — private key material in the header (OID4VCI 1.0 F.4, #42)', () => {
  it('rejects a proof whose jwk carries the private scalar d, even with a valid signature', async () => {
    const keys = await generateKeyPair('ES256', { extractable: true });
    const { d } = await exportJWK(keys.privateKey);
    const { jwt } = await makeProofJwt({ nonce: 'n1', ...keys, extraJwk: { d } });
    const err = await verifyHolderProofJwt(jwt, ISSUER_URL, 'n1').catch(e => e);
    expect(err).toBeInstanceOf(ProofVerificationError);
    expect(err.code).toBe('invalid_proof');
    expect(err.message).toMatch(/private key/i);
  });

  it.each(['p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'])('rejects a jwk carrying the private/symmetric member %s', async (member) => {
    const { jwt } = await makeProofJwt({ nonce: 'n1', extraJwk: { [member]: 'AAAA' } });
    const err = await verifyHolderProofJwt(jwt, ISSUER_URL, 'n1').catch(e => e);
    expect(err).toBeInstanceOf(ProofVerificationError);
    expect(err.message).toMatch(/private key/i);
  });
});

describe('publicHolderJwk (#45: key embedded as cnf.jwk)', () => {
  it('keeps only the public EC P-256 members and drops a private d', async () => {
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const full = await exportJWK(privateKey);
    expect(full.d).toBeTruthy();
    expect(publicHolderJwk({ ...full, kid: 'k1', use: 'sig' })).toEqual({ kty: 'EC', crv: 'P-256', x: full.x, y: full.y });
  });

  it('refuses keys other than EC P-256', async () => {
    const { publicKey: p384 } = await generateKeyPair('ES384');
    expect(() => publicHolderJwk({ kty: 'RSA', n: 'x', e: 'AQAB' })).toThrow(ProofVerificationError);
    const p384Jwk = await exportJWK(p384);
    expect(() => publicHolderJwk(p384Jwk)).toThrow(ProofVerificationError);
    expect(() => publicHolderJwk({ kty: 'EC', crv: 'P-256', x: 'only-x' })).toThrow(ProofVerificationError);
  });
});

/**
 * #42: algorithm, key type and time rules are enforced by VeriCred's own
 * policy, before the crypto library sees the proof. `stage` tells the two
 * apart: 'policy' = rejected by an explicit VeriCred rule, 'signature' =
 * rejected by the JOSE library (bad signature, malformed JWS, wrong aud).
 */
describe('verifyHolderProofJwt — explicit policy (#42)', () => {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

  /** A proof with a hand-written header; the signature is from a valid ES256 proof. */
  async function forged(headerPatch: Record<string, unknown>, nonce = 'n'): Promise<string> {
    const keys = await generateKeyPair('ES256');
    const jwk = await exportJWK(keys.publicKey);
    const valid = await new SignJWT({ aud: ISSUER_URL, iat: Math.floor(Date.now() / 1000), nonce })
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk })
      .sign(keys.privateKey);
    const [, payload, sig] = valid.split('.');
    const header: Record<string, unknown> = { alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk, ...headerPatch };
    for (const [k, v] of Object.entries(header)) if (v === undefined) delete header[k];
    return `${b64(header)}.${payload}.${sig}`;
  }

  async function rejection(jwt: string, nonce = 'n'): Promise<ProofVerificationError> {
    const err = await verifyHolderProofJwt(jwt, ISSUER_URL, nonce).catch(e => e);
    expect(err).toBeInstanceOf(ProofVerificationError);
    return err as ProofVerificationError;
  }

  it('publishes exactly the algorithms it enforces', () => {
    expect(PROOF_SIGNING_ALGS).toEqual(['ES256']);
  });

  it.each([
    ['missing alg', { alg: undefined }],
    ['alg none', { alg: 'none' }],
    ['symmetric HS256', { alg: 'HS256' }],
    ['ES384', { alg: 'ES384' }],
    ['EdDSA', { alg: 'EdDSA' }],
    ['RS256', { alg: 'RS256' }],
  ])('rejects %s by policy, before the crypto library', async (_label, patch) => {
    const err = await rejection(await forged(patch));
    expect(err.code).toBe('invalid_proof');
    expect(err.stage).toBe('policy');
    expect(err.message).toMatch(/alg/);
  });

  it('rejects an EdDSA key signed with EdDSA by policy', async () => {
    const keys = await generateKeyPair('EdDSA');
    const jwk = await exportJWK(keys.publicKey);
    const jwt = await new SignJWT({ aud: ISSUER_URL, iat: Math.floor(Date.now() / 1000), nonce: 'n' })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'openid4vci-proof+jwt', jwk })
      .sign(keys.privateKey);
    const err = await rejection(jwt);
    expect(err.stage).toBe('policy');
  });

  it('rejects an ES256 header whose jwk is not EC P-256 by policy', async () => {
    const { publicKey } = await generateKeyPair('ES384');
    const err = await rejection(await forged({ jwk: await exportJWK(publicKey) }));
    expect(err.stage).toBe('policy');
    expect(err.message).toMatch(/P-256/);
  });

  it('rejects a proof whose iat lies in the future beyond the allowed skew', async () => {
    const { jwt } = await makeProofJwt({ iatOffset: MAX_PROOF_CLOCK_SKEW_SECONDS + 60, nonce: 'n' });
    const err = await rejection(jwt);
    expect(err.code).toBe('invalid_proof');
    expect(err.stage).toBe('policy');
    expect(err.message).toMatch(/future/);
  });

  it('accepts a proof whose iat is ahead by less than the allowed skew', async () => {
    const { jwt } = await makeProofJwt({ iatOffset: MAX_PROOF_CLOCK_SKEW_SECONDS - 10, nonce: 'n' });
    await expect(verifyHolderProofJwt(jwt, ISSUER_URL, 'n')).resolves.toBeDefined();
  });

  it('reports a bad signature as stage signature, with the standard error code', async () => {
    const other = await exportJWK((await generateKeyPair('ES256')).publicKey);
    const err = await rejection(await forged({ jwk: other }));
    expect(err.stage).toBe('signature');
    expect(err.code).toBe('invalid_proof'); // OID4VCI 1.0 §8.3.1.2 has no invalid_proof_jwt
  });

  it('keeps nonce and freshness rejections as policy', async () => {
    const { jwt } = await makeProofJwt({ iatOffset: -310, nonce: 'n' });
    expect((await rejection(jwt)).stage).toBe('policy');
    const { jwt: j2 } = await makeProofJwt({ nonce: 'a' });
    const err = await rejection(j2, 'b');
    expect([err.code, err.stage]).toEqual(['invalid_nonce', 'policy']);
  });
});

/** #49: rejection messages reach the admin console; they must not echo raw wallet input. */
describe('verifyHolderProofJwt — no raw untrusted input in messages (#49)', () => {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const payload = '<img src=x onerror=alert(1)>';

  it.each([
    ['typ', { typ: payload, alg: 'ES256', jwk: { kty: 'EC' } }],
    ['alg', { typ: 'openid4vci-proof+jwt', alg: payload, jwk: { kty: 'EC', crv: 'P-256', x: 'a', y: 'b' } }],
  ])('does not echo markup from the %s header', async (_name, header) => {
    const err = await verifyHolderProofJwt(`${b64(header)}.${b64({})}.sig`, ISSUER_URL, 'n').catch(e => e);
    expect(err).toBeInstanceOf(ProofVerificationError);
    expect(err.message).not.toMatch(/[<>"']/);
    expect(err.message).not.toContain('onerror=alert(1)');
  });

  it('truncates long untrusted values', async () => {
    const header = { typ: 'x'.repeat(5000), alg: 'ES256' };
    const err = await verifyHolderProofJwt(`${b64(header)}.${b64({})}.sig`, ISSUER_URL, 'n').catch(e => e);
    expect(err.message.length).toBeLessThan(200);
  });
});
