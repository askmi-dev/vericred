/**
 * OID4VCI 1.0 Nonce Endpoint (section 7).
 *
 * Wallets that follow 1.0 fetch the c_nonce here and ignore the one in the
 * token response. The endpoint is public, so issuing a nonce must not write
 * state: a nonce is `<random>.<expiry>.<HMAC>` under a key that exists only
 * in this process.
 *
 * Single use: consumed nonces are remembered until they expire. That set is
 * in memory on purpose. A restart discards it together with the key, so every
 * nonce from before the restart is invalid and no proof can be replayed across
 * it. The wallet gets invalid_nonce and fetches a new one.
 *
 * Several processes behind one URL would reject each other's nonces (fail
 * closed). VeriCred runs as a single process today (see state-store.ts).
 */
import { Router as createRouter } from 'express';
import type { Router } from 'express';
import { createHmac, randomBytes, timingSafeEqual } from 'crypto';

export const NONCE_TTL_MS = 5 * 60 * 1000;

const key = randomBytes(32);
/** Consumed nonce -> expiry. Only authenticated issuance adds entries. */
const consumed = new Map<string, number>();

const mac = (body: string): string => createHmac('sha256', key).update(body).digest('base64url');

export function issueNonce(now = Date.now()): string {
  const body = `${randomBytes(16).toString('base64url')}.${now + NONCE_TTL_MS}`;
  return `${body}.${mac(body)}`;
}

/** True when this process issued the nonce, it has not expired and was not used. */
export function isUsableNonce(nonce: string, now = Date.now()): boolean {
  const cut = nonce.lastIndexOf('.');
  if (cut < 0) return false;
  const body = nonce.slice(0, cut);
  const given = Buffer.from(nonce.slice(cut + 1));
  const expected = Buffer.from(mac(body));
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return false;
  return now <= Number(body.slice(body.lastIndexOf('.') + 1)) && !consumed.has(nonce);
}

/** Check and mark as used in one synchronous step; false if no longer usable. */
export function consumeNonce(nonce: string, now = Date.now()): boolean {
  for (const [n, expiresAt] of consumed) if (expiresAt < now) consumed.delete(n);
  if (!isUsableNonce(nonce, now)) return false;
  consumed.set(nonce, now + NONCE_TTL_MS);
  return true;
}

export function createNonceRouter(): Router {
  const router = createRouter();
  router.post('/nonce', (_req, res) => {
    res.set('Cache-Control', 'no-store').json({ c_nonce: issueNonce() });
  });
  return router;
}
