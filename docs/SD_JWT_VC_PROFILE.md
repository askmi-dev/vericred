# SD-JWT VC Output Profile

Status: decided, 2026-12-12. Tracking: #45. Cross-repo contract table: #86.

This file states what a VeriCred credential looks like on the wire, so wallets and verifiers (miTch or any other) can implement against it. It is a contract description, not a conformance certificate.

## Pinned specifications

| Spec | Version | Why this version |
|---|---|---|
| OpenID for Verifiable Credential Issuance | [1.0 Final](https://github.com/openid/OpenID4VCI/tree/423354bffcd6a01e1cbda2ab2050ae4d67e0830c) | Final, stable reference for issuance |
| SD-JWT-based Verifiable Credentials | [draft-ietf-oauth-sd-jwt-vc-11](https://github.com/oauth-wg/oauth-sd-jwt-vc/tree/8d0390e5b54bf2f4aae4f660ce61bfe94b352035) | The version OID4VCI 1.0 cites normatively. Newer drafts exist; moving to them is a separate decision. |
| Token Status List | draft-21 | See [STATUS_LIST_PROFILE.md](STATUS_LIST_PROFILE.md) |

## Credential

| Element | Value | Status |
|---|---|---|
| Format identifier (metadata, credential response) | `dc+sd-jwt` (OID4VCI 1.0, SD-JWT VC format profile) | ✅ decided |
| JOSE header `typ` | `dc+sd-jwt` (SD-JWT VC draft-11). `config.credential.format: "vc+sd-jwt"` exists only for wallets on pre-Nov-2024 drafts; draft-11 asks verifiers to accept both for a transition period. Do not set it without a concrete wallet that needs it. | ✅ decided |
| `alg` | ES256, `x5c` when a certificate chain is configured | ✅ |
| `cnf` | `{ "jwk": { "kty": "EC", "crv": "P-256", "x", "y" } }`, public members only | ✅ decided (this change) |
| `vct` | URN, default `urn:vericred:<issuer-host>:<templateId>`, overridable per template; also published in metadata | ✅ decided, see below |
| `status` | `status.status_list { idx, uri }` | ✅ see status profile |
| `iss`, `iat`, `exp`, `sub`, `jti`, `_sd`, `_sd_alg: sha-256` | `iat`/`exp` rounded to the UTC day (batch unlinkability); `sub` is a pairwise pseudonym | unchanged |

### Holder binding: why `cnf.jwk`

SD-JWT VC draft-11 says `cnf` is REQUIRED for key binding and RECOMMENDS a JWK (RFC 7800 §3.2). The KB-JWT has to be verified with the key named in `cnf`. With the former `cnf.jkt` (thumbprint only), a verifier has no key to check the KB-JWT against unless it obtains the key some other way. No standard flow provides that, and miTch reads only `cnf.jwk`. So `jkt` made the holder binding effectively unverifiable.

Privacy: `jwk` and `jkt` are equally linkable. Both are unique per holder key. Unlinkability comes from batch issuance with one fresh key per copy (`unlinkable-batch.test.ts`), not from the `cnf` form.

Security boundary: the key is rebuilt from `kty`, `crv`, `x`, `y` only (`publicHolderJwk` in `src/oid4vci/proof.ts`). Extra public members (`kid`, `use`, …) are dropped. A proof whose header `jwk` carries private or symmetric key material (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`) is **refused** with `invalid_proof` before the key is imported (OID4VCI 1.0 Appendix F.4: the header jwk MUST NOT contain a private key). Refused, not stripped: a wallet that sent its private key has leaked it, so binding a credential to that key would be worthless. Keys other than EC P-256 are refused with `invalid_proof`, matching the advertised `ES256`. The full proof rules are in the next section.

### Migration

Credentials issued before this change carry `cnf.jkt`. They stay valid and revocable until `exp` (default 365 days), but a verifier cannot check their key binding. Wallets that need verifiable binding should request a fresh credential. There is no automatic re-issuance.

## Holder proof (OID4VCI proof JWT, #42)

Decided 2026-12-12. Code: `verifyHolderProofJwt` in `src/oid4vci/proof.ts`. VeriCred's own policy checks run **before** the JOSE library sees the proof, so a rejection never depends on what the library happens to accept.

| Rule | Value | Rejected as |
|---|---|---|
| `typ` | `openid4vci-proof+jwt` | `invalid_proof`, policy |
| `alg` | `ES256` only (`PROOF_SIGNING_ALGS`, published as `proof_signing_alg_values_supported` from the same constant). No default: a missing `alg`, `none`, HMAC, RSA, EdDSA, ES384 are refused. | `invalid_proof`, policy |
| `jwk` | EC P-256 with `x`, `y`; no private or symmetric members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`). Only `kty`, `crv`, `x`, `y` are imported. | `invalid_proof`, policy |
| Signature, `aud` | Checked by jose, pinned to `PROOF_SIGNING_ALGS` (second line of defence) | `invalid_proof`, signature |
| `iat` | Not older than 300 s, not more than 30 s in the future (`MAX_PROOF_CLOCK_SKEW_SECONDS`). jose does not check a future `iat` on its own. | `invalid_proof`, policy |
| `nonce` | An unused `c_nonce` from `POST /nonce` (OID4VCI 1.0), or the current `c_nonce` from the token response (earlier drafts). Single use; one nonce for all proofs in a request. | `invalid_nonce`, policy |

Error codes are the ones OID4VCI 1.0 §8.3.1.2 defines. A failed signature used to return `invalid_proof_jwt`, which the spec does not define; it is now `invalid_proof`. The stage (`policy` or `signature`) is on `ProofVerificationError.stage` for logs and tests; it is not sent to the wallet.

Not covered here: durable nonces (#40), HAIP's stricter proof requirements (#25), key attestations.

## `vct`: URN

Decided 2026-12-12 (owner). Draft-11 requires a Collision-Resistant Name (RFC 7515 §2), and OID4VCI 1.0 requires `vct` in each `credential_configurations_supported` entry.

| | |
|---|---|
| Default | `urn:vericred:<issuer-host>:<templateId>`, e.g. `urn:vericred:issuer.example.de:AgeCredential`. Host lowercased, port percent-encoded (`localhost%3A3000`) as in `did:web`, so it stays one segment. |
| Override | `credential.vct` in the config, per template ID, e.g. `{ "AgeCredential": "urn:eu:example:age:1" }` for a type an ecosystem defines. Must be a collision-resistant name: `urn:<nid>:…`, `https://<host>/…` or `did:<method>:…` (other schemes such as `http:` or an ad-hoc `Age:v1` are refused), and the key must be an existing template ID (a typo would otherwise be ignored and the default burned in). Otherwise startup fails, and issuance (500) and metadata (entry left out) fail closed. |
| Metadata | Every `credential_configurations_supported` entry carries the same `vct` that is issued. |
| Separation | The template ID stays the `credential_configuration_id` and the input to the pairwise `sub` pseudonym, so existing pseudonyms do not change. |
| Code | `src/credentials/vct.ts`, used by `src/oid4vci/issuer.ts`, `src/oid4vci/metadata.ts`, `src/server.ts` (startup check). |

Why a URN rather than an HTTPS URL: a URN gives verifiers nothing to fetch. With an HTTPS `vct`, a verifier may retrieve Type Metadata from the issuer on each verification, which would let the issuer observe when and where credentials are used. Type Metadata, if needed later, can come from a registry or local cache (draft-11 allows both).

Known limits:
- `vericred` is not a registered URN namespace (RFC 8141). The same applies to the EUDI-style `urn:eudi:…` names. Uniqueness rests on the issuer host inside the name, not on IANA registration.
- The value is fixed in every credential. Changing `issuer.url` (the host) or an override changes the `vct` of **new** credentials only. Verifiers that pin a `vct` must be told.
- Credentials issued before this change carry the bare template ID (e.g. `AgeCredential`). Strict verifiers, miTch included, reject them. They expire normally; there is no re-issuance.

## Evidence

`src/oid4vci/__tests__/sd-jwt-vc-profile.test.ts` issues a real credential through `/offer` → `/token` → `/credentials` and verifies the presentation with **@sd-jwt/sd-jwt-vc 0.25.1** (OpenWallet Foundation, Apache-2.0, dev dependency only). That verifier learns the holder key solely from `cnf`:

- valid presentation: issuer signature, disclosure digests, KB-JWT (nonce, audience, `sd_hash`), status VALID
- rejected: KB-JWT signed by another key, wrong audience, wrong nonce, `sd_hash` not covering the presentation
- rejected after revocation, read through the library's own Token Status List reader (`@owf/token-status-list`). This is the independent end-to-end check for #43.

Tests were run 2026-12-12 on Node 22.23.5 with vitest 5.0.3, based on VeriCred `0108f42` plus this change. To show the tests catch errors, faults were introduced and each made a test fail: `cnf.jkt` (the original state), copying the unfiltered holder JWK (`d` appears in `cnf`), MSB-first status bits, and (review follow-up) removing `d` from the private-member check (the `d` rejection test fails).

The same test pins the URN `vct`, checks that it matches the metadata, and makes the independent verifier enforce it (`expectedVct`). Unit tests for derivation, port encoding, overrides and rejection of invalid overrides: `src/credentials/__tests__/vct.test.ts`.

**Not covered:** wallets other than this library, a run against miTch, and an automated test of the startup refusal: `vctConfigErrors` is unit-tested, and the refusal in `server.ts` was checked by hand on 2026-12-12 (a mistyped template ID plus an `Age:v1` override: both reported, exit 1), not in CI.
