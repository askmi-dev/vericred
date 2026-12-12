# Status List Profile (revocation wire contract)

Status: decided for VeriCred, 2026-12-12. Tracking: #43. Cross-repo contract table: #86.

This file states which revocation format VeriCred publishes, byte for byte, so a wallet or verifier (miTch or any other) can implement against it. It is a contract description, not a conformance certificate.

## Chosen profile

**IETF Token Status List, [draft-ietf-oauth-status-list-21](https://github.com/oauth-wg/draft-ietf-oauth-status-list/tree/927f8a796aa66f23c9029dec9249bb84f7bf4018)**, JWT format, for all credentials issued since #57.

Why this one and not W3C StatusList2021 or Bitstring Status List: VeriCred issues SD-JWT VC (`dc+sd-jwt`). SD-JWT VC references the IETF Token Status List through the `status.status_list` claim, and the German EUDI ecosystem expects it. The W3C mechanisms belong to the W3C VC data model and use a different claim structure and a different bit order. Mixing them is exactly the failure #43 describes.

## Wire contract

| Element | Value | Code |
|---|---|---|
| Claim in the credential | `status.status_list = { idx: <int>, uri: "<issuer.url>/status/<listId>" }` | `src/oid4vci/issuer.ts` |
| Index assignment | uniformly random unused index (no issuance-order leakage); batch copies get separate indices | `assignStatusIndex` |
| List size | 131072 entries (16384 bytes uncompressed) | `LIST_SIZE` |
| `bits` | `1` (0 = VALID, 1 = INVALID/revoked). No SUSPENDED state. | `buildStatusListJWT` |
| Bit order | index `i` is bit `i % 8` of byte `floor(i / 8)`, **least significant bit first** (spec §4.1) | `buildBitstring` |
| Compression | DEFLATE in the **ZLIB** data format (RFC 1950). Not GZIP, not raw DEFLATE. | `deflateSync` |
| `lst` encoding | base64url without padding | |
| Status List Token | JWT, header `typ: statuslist+jwt`, ES256, `x5c` when a chain is configured | |
| Token claims | `iss`, `sub` (= the `uri` above), `iat`, `exp` (= `iat` + 24 h), `ttl` = 300 s, `status_list { bits, lst }` | |
| HTTP | `GET /status/<listId>`, `Content-Type: application/statuslist+jwt`; unknown list → 404; invalid signing chain → 503 | `src/revocation/router.ts` |
| Refresh | Re-signed on any revocation, otherwise served from a 5-minute cache | |

Worked example from the spec: statuses `[1,0,0,1,1,1,0,1, 1,1,0,0,0,1,0,1]` for indices 0–15 give the bytes `0xB9 0xA3`. Index 0 → `0x01`, index 7 → `0x80`, index 8 → byte 1 `0x01`.

## Evidence

`src/revocation/__tests__/token-status-list-vectors.test.ts` checks the published list against vectors from the specification (the 16-entry example and the 2^20-entry appendix vector), not against data from VeriCred's own encoder. It covers boundary indices 0, 7, 8 and 131071, and the ZLIB header.

To show the tests actually catch errors, three faults were introduced one at a time and the tests then failed (2026-12-12, VeriCred `0108f42`, Node, vitest 5.0.3): MSB-first encoder, GZIP instead of ZLIB, MSB-first test reader.

**Not covered by this evidence:**
- A real end-to-end run against **miTch**. That needs a miTch reader for this profile (Late-bloomer420/miTch#400). An end-to-end run against an independent library exists: `src/oid4vci/__tests__/sd-jwt-vc-profile.test.ts` issues, verifies VALID, revokes and is rejected, all through `@sd-jwt/sd-jwt-vc` and `@owf/token-status-list` (see [SD_JWT_VC_PROFILE.md](SD_JWT_VC_PROFILE.md)).
- Verification of the Status List Token's signature and trust chain on the verifier side. That is the verifier's job (ADR-ISSUER-DOES-NOT-VERIFY).

## Legacy list (StatusList2021)

Stores created before #57 keep their old list ID as `legacyListId`, and it is still served as a StatusList2021 JWT so earlier revocations stay visible. That legacy format is **deliberately non-conformant**: LSB-first, no GZIP, reproduced byte for byte because existing verifiers were built against it. A spec-conformant StatusList2021 verifier fails to gunzip and rejects it (fail-closed). New credentials never reference it. It retires once the last legacy credential has expired.

Migration rule: a store is classified as legacy only on positive evidence (`nextIndex` present or `"format": "statuslist2021"`). An unclassifiable store with credentials is refused until an operator marks it (`statuslist.ts`, `migrateLegacyStore`).

## Compatibility with miTch (observed 2026-12-12, miTch `a33fadb`)

Static source reading only, not executed:

- miTch's `SDJWTStatusResolver` (`src/packages/shared-crypto/src/status-resolver.ts`) reads the correct claim `status.status_list.{idx,uri}`, but hands it to the StatusList2021 checker.
- That checker (`src/packages/revocation-statuslist/src/index.ts`) does accept `typ: statuslist+jwt`. It then reads `credentialSubject.encodedList`, decodes plain base64 without inflating, and checks MSB-first (`1 << (7 - bitIndex)`).
- A VeriCred Status List Token has no `credentialSubject`, so miTch cannot evaluate it today. From the code, the parse error most likely leads to `DENY` (status unavailable), i.e. fail-closed but unusable. Even after a field-name fix it would read the wrong bit without inflation and the LSB-first order.

The fix belongs in miTch: a Token Status List reader (inflate ZLIB, LSB-first, `bits`, `status_list.lst`). VeriCred does not change its format to match, because that would break spec conformance and every other EUDI wallet.
