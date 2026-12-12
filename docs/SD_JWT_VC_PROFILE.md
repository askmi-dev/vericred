# SD-JWT VC Output Profile

Status: partly decided, 2026-12-12. Tracking: #45. Cross-repo contract table: #86.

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
| `vct` | currently the internal template ID (e.g. `AgeCredential`) | ❌ **open**, see below |
| `status` | `status.status_list { idx, uri }` | ✅ see status profile |
| `iss`, `iat`, `exp`, `sub`, `jti`, `_sd`, `_sd_alg: sha-256` | `iat`/`exp` rounded to the UTC day (batch unlinkability); `sub` is a pairwise pseudonym | unchanged |

### Holder binding: why `cnf.jwk`

SD-JWT VC draft-11 says `cnf` is REQUIRED for key binding and RECOMMENDS a JWK (RFC 7800 §3.2). The KB-JWT has to be verified with the key named in `cnf`. With the former `cnf.jkt` (thumbprint only), a verifier has no key to check the KB-JWT against unless it obtains the key some other way. No standard flow provides that, and miTch reads only `cnf.jwk`. So `jkt` made the holder binding effectively unverifiable.

Privacy: `jwk` and `jkt` are equally linkable. Both are unique per holder key. Unlinkability comes from batch issuance with one fresh key per copy (`unlinkable-batch.test.ts`), not from the `cnf` form.

Security boundary: the key is rebuilt from `kty`, `crv`, `x`, `y` only (`publicHolderJwk` in `src/oid4vci/proof.ts`). A wallet that wrongly sends its private `d`, or extra members, never gets them published in the credential. Keys other than EC P-256 are refused with `invalid_proof`, matching the advertised `ES256`. Stricter checks on the proof itself (algorithm allowlist, rejecting private JWKs outright) are #42.

### Migration

Credentials issued before this change carry `cnf.jkt`. They stay valid and revocable until `exp` (default 365 days), but a verifier cannot check their key binding. Wallets that need verifiable binding should request a fresh credential. There is no automatic re-issuance.

## Open decision: `vct`

Draft-11 requires a Collision-Resistant Name (RFC 7515 §2). OID4VCI 1.0 requires `vct` in each `credential_configurations_supported` entry. miTch rejects non-URI values. Today VeriCred uses the template ID and does not publish `vct` in metadata, so wallets that check this reject the credential.

Options under consideration (owner decision pending):

1. **URN**, e.g. `urn:vericred:<issuer-domain>:AgeCredential`, overridable per template. Verifiers never contact the issuer, so verifications can't be tracked, and the style matches the EUDI one (`urn:eudi:pid:1`). Type Metadata only via a registry or local cache.
2. **HTTPS URL at the issuer**, e.g. `https://<issuer>/vct/AgeCredential`. Allows Type Metadata retrieval (draft-11, "Retrieving Type Metadata"), but each retrieval tells the issuer that a verification is taking place, and the type is tied to the domain.
3. **Config only**, no default. Every operator sets `vct` per template; startup fails without it.

Whichever is chosen: keep the internal template ID / `credential_configuration_id` separate from `vct`, publish `vct` in metadata, and decide whether old `vct` values stay accepted anywhere.

## Evidence

`src/oid4vci/__tests__/sd-jwt-vc-profile.test.ts` issues a real credential through `/offer` → `/token` → `/credentials` and verifies the presentation with **@sd-jwt/sd-jwt-vc 0.25.1** (OpenWallet Foundation, Apache-2.0, dev dependency only). That verifier learns the holder key solely from `cnf`:

- valid presentation: issuer signature, disclosure digests, KB-JWT (nonce, audience, `sd_hash`), status VALID
- rejected: KB-JWT signed by another key, wrong audience, wrong nonce, `sd_hash` not covering the presentation
- rejected after revocation, read through the library's own Token Status List reader (`@owf/token-status-list`). This is the independent end-to-end check for #43.

Tests were run 2026-12-12 on Node 22.23.5 with vitest 5.0.3, based on VeriCred `0108f42` plus this change. To show the tests catch errors, faults were introduced and each made a test fail: `cnf.jkt` (the original state), copying the unfiltered holder JWK (`d` appears in `cnf`), MSB-first status bits.

**Not covered:** wallets other than this library, `vct` (open), and a run against miTch.
