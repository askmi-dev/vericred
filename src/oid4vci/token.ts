/**
 * Pre-authorized code flow token endpoint.
 * Validates the pre-auth code and issues an access token with a c_nonce
 * for holder proof-of-possession binding.
 */
import { Router as createRouter } from 'express';
import type { Router } from 'express';
import { randomBytes } from 'crypto';
import { logInterop } from './interop-logger.js';
import { loadConfig } from '../config/loader.js';

export interface AccessTokenEntry {
  holderData: Record<string, unknown>;
  expiresAt: number;
  cNonce: string;
  cNonceExpiresAt: number;
  credentialType?: string;
  claims?: Record<string, unknown>;
  /** #26: Art. 6a audit context, captured at offer creation time */
  provenance?: {
    connectorType: 'json' | 'postgres' | 'mysql' | 'rest' | 'csv' | 'manual';
    sourceRef: string;
    verificationMode: 'authoritative-source' | 'admin-attested';
    identifierHash: string;
    lookupAt: string;
  };
}

/** The only grant /token accepts. Also published in the authorization server metadata. */
export const PRE_AUTHORIZED_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';

const C_NONCE_TTL_MS = 5 * 60 * 1000; // 5 minutes

// #31: offers/tokens live behind the OfferStore interface — file-backed
// by default (restart-safe), in-memory only when explicitly selected.
// Store operations may throw StorePersistenceError when a state
// transition cannot be made durable; every caller below fails closed:
// a pre-auth code whose consume is not durable must never yield a token.
import { createOfferStore } from './state-store.js';
const store = createOfferStore();

/**
 * Both maps carry holderData (and, for the consent-gate path, a claims
 * snapshot) -- the same PII-retention concern consent.ts's
 * sweepExpiredConsentRecords addresses, for the two stores downstream of
 * it. A pre-auth code that's never redeemed, or an access token past its
 * 5-minute window, otherwise sits here indefinitely: expiresAt is only
 * ever checked at lookup time, never swept proactively. Exported so
 * tests can trigger it deterministically instead of waiting on the real
 * interval.
 */
export function sweepExpiredTokens(): { preAuthCodes: number; accessTokens: number } {
  return store.sweep(Date.now());
}

const tokenSweepTimer = setInterval(sweepExpiredTokens, 15 * 60 * 1000);
tokenSweepTimer.unref?.();

/**
 * `claims`, when given, is a snapshot already computed and shown to the
 * holder (the consent-gate path) -- /credentials must issue exactly this,
 * never recompute live, or the signed credential could drift from what
 * was reviewed (a config change or a date boundary crossed during the
 * consent window). Omitted for the non-consent path, where /credentials
 * computes claims live as it always has.
 */
export function issuePreAuthCode(
  holderData: Record<string, unknown>,
  credentialType?: string,
  claims?: Record<string, unknown>,
  provenance?: AccessTokenEntry['provenance']
): string {
  const code = randomBytes(16).toString('hex');
  store.putPreAuthCode(code, {
    holderData,
    expiresAt: Date.now() + 10 * 60 * 1000, // 10 min
    credentialType,
    claims,
    provenance,
  });
  return code;
}

/**
 * Build a standard OID4VCI credential-offer object + deep-link URI from a
 * pre-authorized code. Shared by POST /offer (issues immediately) and the
 * consent gate's decideConsent (issues only after holder approval) so the
 * offer shape is defined exactly once.
 */
export function buildCredentialOffer(code: string, credentialType: string): {
  offer: Record<string, unknown>;
  offer_uri: string;
} {
  const config = loadConfig();

  const offer = {
    credential_issuer: config.issuer.url,
    credential_configuration_ids: [credentialType],
    grants: {
      'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
        'pre-authorized_code': code,
        user_pin_required: false,
      },
    },
  };

  const offerUri = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`;
  return { offer, offer_uri: offerUri };
}

export function lookupAccessToken(token: string): AccessTokenEntry | null {
  const entry = store.getAccessToken(token);
  if (!entry) return null;
  if (entry.expiresAt < Date.now()) {
    // Evict on access too, not just on the periodic sweep.
    store.deleteAccessToken(token);
    return null;
  }
  return entry;
}

/** Commit c_nonce consumption before signing (single-use nonce). */
export function rotateNonce(token: string, expectedNonce?: string): string | null {
  const entry = store.getAccessToken(token);
  if (!entry || entry.expiresAt < Date.now()) return null;
  if (expectedNonce !== undefined && entry.cNonce !== expectedNonce) return null;
  // Copy rather than mutate the stored entry: failure must restore both
  // the nonce and its original expiry, including for in-memory callers.
  const rotated = { ...entry, cNonce: randomBytes(16).toString('hex'), cNonceExpiresAt: Date.now() + C_NONCE_TTL_MS };
  try {
    store.putAccessToken(token, rotated);
  } catch (err) {
    // Roll back so callers do not hand out a nonce that is not durable.
    console.error('[token] c_nonce rotation could not be persisted; keeping previous nonce:', (err as Error).message);
    return null;
  }
  return rotated.cNonce;
}

export function createTokenRouter(): Router {
  const router = createRouter();

  router.post('/token', (req, res) => {
    const { grant_type, 'pre-authorized_code': code } = req.body as Record<string, string>;

    if (grant_type !== PRE_AUTHORIZED_CODE_GRANT) {
      logInterop({ type: 'error', category: 'token', message: 'Unsupported grant type', details: { grant_type } });
      res.status(400).json({ error: 'unsupported_grant_type' });
      return;
    }

    // takePreAuthCode is get+delete: pre-auth codes are single-use.
    // If the removal cannot be made durable the code is NOT consumed;
    // fail closed with server_error rather than issue a token for a
    // code a restart could resurrect.
    let entry;
    try {
      entry = store.takePreAuthCode(code);
    } catch (err) {
      logInterop({ type: 'error', category: 'token', message: 'Pre-auth code consume not durable; refusing token issuance', details: { error: (err as Error).message } });
      res.status(500).json({ error: 'server_error' });
      return;
    }
    if (!entry || entry.expiresAt < Date.now()) {
      logInterop({ type: 'warning', category: 'token', message: 'Invalid or expired pre-authorized code' });
      res.status(400).json({ error: 'invalid_grant' });
      return;
    }
    logInterop({ type: 'info', category: 'token', message: 'Token issued via Pre-Auth code', details: { type: entry.credentialType } });
    const accessToken = randomBytes(32).toString('hex');
    const cNonce = randomBytes(16).toString('hex');

    try {
      store.putAccessToken(accessToken, {
        holderData: entry.holderData,
        expiresAt: Date.now() + 5 * 60 * 1000,
        cNonce,
        cNonceExpiresAt: Date.now() + C_NONCE_TTL_MS,
        credentialType: entry.credentialType,
        claims: entry.claims,
        provenance: entry.provenance,
      });
    } catch (err) {
      logInterop({ type: 'error', category: 'token', message: 'Access-token persistence failed; not returning token', details: { error: (err as Error).message } });
      res.status(500).json({ error: 'server_error' });
      return;
    }

    res.json({
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 300,
      c_nonce: cNonce,
      c_nonce_expires_in: 300,
    });
  });

  return router;
}
