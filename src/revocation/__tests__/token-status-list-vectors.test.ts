/**
 * Conformance of the published Token Status List against vectors taken from
 * the specification, not from VeriCred's own encoder (issue #43).
 *
 * Source: draft-ietf-oauth-status-list-21
 * (oauth-wg/draft-ietf-oauth-status-list @ 927f8a796aa66f23c9029dec9249bb84f7bf4018),
 * section "Compressed Byte Array" and appendix "Test vectors for Status List encoding".
 *
 * Profile pinned here: bits = 1, bit order LSB-first within each byte, byte
 * array compressed with DEFLATE in the ZLIB data format (RFC 1950), base64url
 * without padding. See docs/STATUS_LIST_PROFILE.md.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { existsSync, rmSync, mkdirSync, writeFileSync } from 'fs';
import { inflateSync } from 'zlib';
import { jwtVerify } from 'jose';
import { buildStatusListJWT } from '../statuslist.js';
import { getIssuerKeyPair } from '../../keys/manager.js';
import { decodeStatusList, statusAt } from './token-status-helpers.js';

const DATA_DIR = './data-test-tsl-vectors';
const LIST_SIZE = 131072;

/** Spec §"Compressed Byte Array", 1-bit example: status[0..15]. */
const SPEC_16_STATUSES = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];
const SPEC_16_BYTES = [0xb9, 0xa3];
const SPEC_16_LST = 'eNrbuRgAAhcBXQ';

/** Spec appendix, 1-bit Status List of 2^20 entries; every other index is VALID (0). */
const SPEC_APPENDIX_REVOKED = [
  0, 1993, 25460, 159495, 495669, 554353, 645645, 723232, 854545, 934534, 1000345,
];
const SPEC_APPENDIX_LST = [
  'eNrt3AENwCAMAEGogklACtKQPg9LugC9k_ACvreiogE',
  'AAKkeCQAAAAAAAAAAAAAAAAAAAIBylgQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  'AAAAAAAAAAAAAAAAAAAXG9IAAAAAAAAAPwsJAAAAAAAAAAAAAAAvhsSAAAAAAAAAAA',
  'A7KpLAAAAAAAAAAAAAAAAAAAAAJsLCQAAAAAAAAAAADjelAAAAAAAAAAAKjDMAQAAA',
  'ACAZC8L2AEb',
].join('');

/** Write a Token Status List store whose credentials sit at chosen indices. */
function seedStore(entries: Array<{ idx: number; revoked: boolean }>): void {
  writeFileSync(`${DATA_DIR}/statuslist.json`, JSON.stringify({
    listId: 'tsl-vectors',
    format: 'token-status-list',
    issuedCredentials: entries.map(({ idx, revoked }) => ({
      credentialId: `c${idx}`,
      holderEmail: 'vector@example.com',
      statusIndex: idx,
      listId: 'tsl-vectors',
      issuedAt: '2026-12-12T00:00:00Z',
      revoked,
    })),
  }));
}

async function publishedStatusList(): Promise<{ bits: number; lst: string }> {
  const { publicKey } = await getIssuerKeyPair();
  const { payload } = await jwtVerify(await buildStatusListJWT(), publicKey);
  return payload.status_list as { bits: number; lst: string };
}

describe('Token Status List conformance vectors (draft-ietf-oauth-status-list-21)', () => {
  beforeEach(() => {
    process.env['DATA_DIR'] = DATA_DIR;
    if (existsSync(DATA_DIR)) rmSync(DATA_DIR, { recursive: true, force: true });
    mkdirSync(DATA_DIR, { recursive: true });
  });

  afterEach(() => {
    if (existsSync(DATA_DIR)) rmSync(DATA_DIR, { recursive: true, force: true });
  });

  describe('encoder: VeriCred-published list matches the spec byte array', () => {
    it('reproduces the 16-entry example bytes 0xB9 0xA3 (LSB-first)', async () => {
      seedStore(SPEC_16_STATUSES.map((s, idx) => ({ idx, revoked: s === 1 })));
      const { bits, lst } = await publishedStatusList();
      expect(bits).toBe(1);

      const bytes = decodeStatusList(lst);
      expect(bytes.length).toBe(LIST_SIZE / 8);
      expect(Array.from(bytes.subarray(0, 2))).toEqual(SPEC_16_BYTES);
      expect(bytes.subarray(2).every(b => b === 0)).toBe(true);
    });

    it('places boundary indices 0, 7, 8 and the last index in the right byte and bit', async () => {
      const last = LIST_SIZE - 1;
      for (const [idx, byteIndex, byteValue] of [
        [0, 0, 0x01],
        [7, 0, 0x80],
        [8, 1, 0x01],
        [last, last >> 3, 0x80],
      ] as const) {
        seedStore([{ idx, revoked: true }]);
        const bytes = decodeStatusList((await publishedStatusList()).lst);
        expect({ idx, byte: bytes[byteIndex] }).toEqual({ idx, byte: byteValue });
        expect(bytes.filter(b => b !== 0)).toHaveLength(1);
      }
    });

    it('leaves a list with only active credentials all-zero (VALID)', async () => {
      seedStore([{ idx: 0, revoked: false }, { idx: 4711, revoked: false }]);
      const bytes = decodeStatusList((await publishedStatusList()).lst);
      expect(bytes.every(b => b === 0)).toBe(true);
    });
  });

  describe('transport: lst is base64url of a ZLIB (RFC 1950) stream', () => {
    it('uses unpadded base64url and a ZLIB header, not raw DEFLATE or GZIP', async () => {
      seedStore([{ idx: 3, revoked: true }]);
      const { lst } = await publishedStatusList();
      expect(lst).toMatch(/^[A-Za-z0-9_-]+$/);

      const raw = Buffer.from(lst, 'base64url');
      expect(raw[0]! & 0x0f).toBe(8); // CM = 8: DEFLATE
      expect(((raw[0]! << 8) | raw[1]!) % 31).toBe(0); // FCHECK (RFC 1950 §2.2)
      expect(raw[0] === 0x1f && raw[1] === 0x8b).toBe(false); // not GZIP
      expect(() => inflateSync(raw)).not.toThrow();
    });
  });

  describe('reference reader used by the tests agrees with the spec', () => {
    it('decodes the 16-entry spec lst to the spec statuses', () => {
      expect(Array.from(decodeStatusList(SPEC_16_LST))).toEqual(SPEC_16_BYTES);
      expect(SPEC_16_STATUSES.map((_, i) => statusAt(SPEC_16_LST, i))).toEqual(SPEC_16_STATUSES);
    });

    it('decodes the 2^20-entry appendix vector', () => {
      expect(decodeStatusList(SPEC_APPENDIX_LST).length).toBe(2 ** 20 / 8);
      for (const idx of SPEC_APPENDIX_REVOKED) expect({ idx, s: statusAt(SPEC_APPENDIX_LST, idx) }).toEqual({ idx, s: 1 });
      for (const idx of [1, 7, 8, 1992, 1994, 2 ** 20 - 1]) {
        expect({ idx, s: statusAt(SPEC_APPENDIX_LST, idx) }).toEqual({ idx, s: 0 });
      }
    });
  });
});
