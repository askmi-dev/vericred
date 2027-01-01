/**
 * OID4VCI Holder Proof Verification
 *
 * Verifies a proof-of-possession JWT per OpenID for VCI spec.
 *
 * Expected holder proof JWT:
 *   Header: { "typ": "openid4vci-proof+jwt", "alg": "ES256", "jwk": { ...holder_public_jwk } }
 *   Payload: { "iss": "<holder_did>", "aud": "<issuer_url>", "iat": <unix_ts>, "nonce": "<c_nonce>" }
 *
 * Verification steps (policy checks 1-4 run before the crypto library, #42):
 *   1. Header typ === "openid4vci-proof+jwt"
 *   2. Header contains a jwk without private or symmetric members (OID4VCI 1.0 F.4)
 *   3. Header alg is in PROOF_SIGNING_ALGS (ES256; no default, no "none")
 *   4. jwk is EC P-256; only kty/crv/x/y are imported
 *   5. Signature valid against that key, aud matches the issuer URL (jose,
 *      pinned to PROOF_SIGNING_ALGS)
 *   6. iat within [now - MAX_PROOF_AGE_SECONDS, now + MAX_PROOF_CLOCK_SKEW_SECONDS]
 *   7. nonce matches the expected c_nonce (Nonce Endpoint, or token response)
 *   8. JWK thumbprint is computed (RFC 7638) → used as pairwise pseudonym input
 *
 * Every rejection is a ProofVerificationError with an OID4VCI error code
 * (invalid_proof / invalid_nonce) and a stage: 'policy' or 'signature'.
 */

import { jwtVerify, importJWK, calculateJwkThumbprint, decodeJwt } from 'jose';
import type { JWK } from 'jose';

const MAX_PROOF_AGE_SECONDS = 300; // 5 minutes

/**
 * Proof signing algorithms VeriCred accepts. The issuer metadata publishes
 * exactly this list (proof_signing_alg_values_supported), so what is
 * advertised and what is enforced cannot drift apart (#42).
 */
export const PROOF_SIGNING_ALGS = ['ES256'] as const;

/**
 * Allowed clock difference between wallet and issuer, in seconds: a proof's
 * iat may be at most this far in the future (OID4VCI 1.0 F.4 asks for an
 * acceptable time window; jose does not check a future iat on its own).
 */
export const MAX_PROOF_CLOCK_SKEW_SECONDS = 30;

/**
 * Show a wallet-supplied header value in an error message without echoing it:
 * rejection messages are written to the interop log and shown in the admin
 * console (#49). Only a short run of plain token characters survives.
 */
function describeUntrusted(value: unknown): string {
  if (value === undefined) return '(missing)';
  const text = typeof value === 'string' ? value : JSON.stringify(value) ?? String(value);
  const safe = text.replace(/[^A-Za-z0-9+._:\/-]/g, '?');
  return safe.length > 40 ? safe.slice(0, 40) + '...' : safe;
}

/**
 * JWK members that only appear in private or symmetric keys
 * (RFC 7518 §6.2.2 EC, §6.3.2 RSA, §6.4 oct).
 */
const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] as const;

export interface HolderProofResult {
  /** RFC 7638 JWK thumbprint — used as input to pairwise pseudonym */
  holderThumbprint: string;
  /**
   * Holder public JWK, public members only ({kty, crv, x, y}). Embedded as
   * cnf.jwk in the issued credential, so a verifier can check the KB-JWT.
   */
  jwk: JWK;
}

/**
 * Where a proof was rejected: 'policy' = an explicit VeriCred rule (algorithm,
 * key type, private members, time window, nonce); 'signature' = the JOSE
 * library (signature, JWS structure, audience). Not sent to the wallet.
 */
export type ProofRejectionStage = 'policy' | 'signature';

export class ProofVerificationError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly stage: ProofRejectionStage = 'policy',
  ) {
    super(message);
    this.name = 'ProofVerificationError';
  }
}

/**
 * The nonce a proof claims to answer, unverified. Only for choosing which
 * issued nonce to check against; verifyHolderProofJwt still verifies it.
 */
export function peekProofNonce(proofJwt: string): string | undefined {
  try {
    const nonce = (decodeJwt(proofJwt) as Record<string, unknown>)['nonce'];
    return typeof nonce === 'string' ? nonce : undefined;
  } catch {
    return undefined;
  }
}

export async function verifyHolderProofJwt(
  proofJwt: string,
  expectedAudience: string,
  expectedNonce: string,
): Promise<HolderProofResult> {
  // 1. Decode header without verification
  const parts = proofJwt.split('.');
  if (parts.length !== 3) {
    throw new ProofVerificationError('invalid_proof', 'Proof JWT must have three parts');
  }

  let header: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf-8')) as Record<string, unknown>;
  } catch {
    throw new ProofVerificationError('invalid_proof', 'Proof JWT header is not valid JSON');
  }

  // 2. Check typ
  if (header['typ'] !== 'openid4vci-proof+jwt') {
    throw new ProofVerificationError(
      'invalid_proof',
      `Proof JWT typ must be openid4vci-proof+jwt, got ${describeUntrusted(header['typ'])}`,
    );
  }

  // 3. Extract holder JWK from header
  const jwk = header['jwk'] as JWK | undefined;
  if (!jwk || typeof jwk !== 'object') {
    throw new ProofVerificationError('invalid_proof', 'Proof JWT header must include holder public key as "jwk"');
  }
  // OID4VCI 1.0 F.4: the header jwk MUST NOT contain a private key. Refused,
  // not stripped: a wallet that sends its private key has leaked it, and the
  // holder binding of that key can no longer be trusted (#42).
  const privateMember = PRIVATE_JWK_MEMBERS.find(m => m in jwk);
  if (privateMember) {
    throw new ProofVerificationError(
      'invalid_proof',
      `Proof JWT header jwk must not contain a private key (member ${privateMember})`,
    );
  }

  // 4. Algorithm and key type by policy, before the crypto library sees the
  // proof (#42). No default: a JWS without alg is refused, not assumed ES256.
  const alg = header['alg'];
  if (typeof alg !== 'string' || !(PROOF_SIGNING_ALGS as readonly string[]).includes(alg)) {
    throw new ProofVerificationError(
      'invalid_proof',
      `Proof JWT alg must be one of ${PROOF_SIGNING_ALGS.join(', ')}, got ${describeUntrusted(alg)}`,
    );
  }
  // Throws (policy) unless EC P-256 with x and y; only these members are imported.
  const holderJwk = publicHolderJwk(jwk);

  // 5. Signature + audience (JOSE library). Pinned to the allowed algorithms.
  let payload: Record<string, unknown>;
  try {
    const key = await importJWK(holderJwk, alg);
    const result = await jwtVerify(proofJwt, key, {
      algorithms: [...PROOF_SIGNING_ALGS],
      audience: expectedAudience,
      clockTolerance: MAX_PROOF_CLOCK_SKEW_SECONDS,
    });
    payload = result.payload as Record<string, unknown>;
  } catch (e) {
    throw new ProofVerificationError(
      'invalid_proof', // OID4VCI 1.0 §8.3.1.2; there is no invalid_proof_jwt
      'Proof JWT verification failed: ' + (e as Error).message,
      'signature',
    );
  }

  // 6. Time window: not older than MAX_PROOF_AGE_SECONDS, not further in
  // the future than MAX_PROOF_CLOCK_SKEW_SECONDS.
  const iat = payload['iat'];
  if (typeof iat !== 'number' || !Number.isFinite(iat)) {
    throw new ProofVerificationError('invalid_proof', 'Proof JWT missing iat');
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (iat - nowSeconds > MAX_PROOF_CLOCK_SKEW_SECONDS) {
    throw new ProofVerificationError(
      'invalid_proof',
      `Proof JWT iat is in the future (${iat - nowSeconds}s > ${MAX_PROOF_CLOCK_SKEW_SECONDS}s allowed skew)`,
    );
  }
  const ageSeconds = nowSeconds - iat;
  if (ageSeconds > MAX_PROOF_AGE_SECONDS) {
    throw new ProofVerificationError(
      'invalid_proof',
      `Proof JWT is too old (${ageSeconds}s > ${MAX_PROOF_AGE_SECONDS}s)`,
    );
  }

  // 7. Check nonce
  const nonce = payload['nonce'] as string | undefined;
  if (!nonce) {
    throw new ProofVerificationError('invalid_proof', 'Proof JWT missing nonce');
  }
  if (nonce !== expectedNonce) {
    throw new ProofVerificationError('invalid_nonce', 'Proof JWT nonce does not match c_nonce');
  }

  // 8. Compute JWK thumbprint (RFC 7638)
  let holderThumbprint: string;
  try {
    holderThumbprint = await calculateJwkThumbprint(holderJwk, 'sha256');
  } catch (e) {
    throw new ProofVerificationError(
      'invalid_proof',
      'Cannot compute JWK thumbprint: ' + (e as Error).message,
    );
  }

  return { holderThumbprint, jwk: holderJwk };
}

/**
 * Reduce a holder JWK to its public EC P-256 members. The credential embeds
 * this key, so it must never carry anything else the wallet sent (above all
 * a private `d`). Only P-256 is advertised (ES256), so other keys are refused.
 */
export function publicHolderJwk(jwk: JWK): JWK {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new ProofVerificationError('invalid_proof', 'Holder key must be an EC P-256 public key');
  }
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}
