/**
 * #68: when the holder source is down, POST /offer answers 503 with no
 * holder data, never 404 "holder not found" and never a hanging request.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import express from 'express';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { createOfferRouter } from '../offer.js';
import { SourceUnavailableError } from '../../connectors/errors.js';
import type { Lookup } from '../../connectors/index.js';

let server: Server | undefined;

async function postOffer(lookup: Lookup): Promise<{ status: number; body: Record<string, unknown> }> {
  const app = express();
  app.use(express.json());
  app.use(createOfferRouter(lookup));
  server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const { port } = server.address() as AddressInfo;
  const res = await fetch(`http://127.0.0.1:${port}/offer`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ holderId: 'holder@example.com' }),
    signal: AbortSignal.timeout(5000),
  });
  return { status: res.status, body: await res.json() as Record<string, unknown> };
}

afterEach(async () => {
  await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
  server = undefined;
  vi.restoreAllMocks();
});

describe('#68: POST /offer when the holder source is unavailable', () => {
  it('answers 503 source_unavailable, not 404, and returns no holder data', async () => {
    const logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const { status, body } = await postOffer(async () => {
      throw new SourceUnavailableError('postgres', 'ECONNREFUSED');
    });
    expect(status).toBe(503);
    expect(body).toEqual({ error: 'source_unavailable' });
    expect(logSpy.mock.calls.flat().join(' ')).not.toContain('holder@example.com');
  });

  it('also fails closed with 503 on an unexpected lookup error, without leaking its message', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { status, body } = await postOffer(() => {
      throw new Error('secret internal detail');
    });
    expect(status).toBe(503);
    expect(JSON.stringify(body)).not.toContain('secret internal detail');
  });
});
