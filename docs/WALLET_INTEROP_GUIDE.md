# Wallet Interoperability Guide

VeriCred implements an issuer-side OID4VCI and SD-JWT VC profile. This is
implementation documentation, not a conformance claim or a list of supported
production wallets. Run the evidence matrix below with synthetic data before
making any wallet-specific claim.

## 1. Supported Formats & Protocols

| Component | Standard | Note |
|-----------|----------|------|
| **Issuance Protocol** | OID4VCI (draft-13+ / 1.0 batch) | Supports Pre-Authorized Code Flow. |
| **Credential Format** | `dc+sd-jwt` | Modern SD-JWT-VC (Digital Credentials); JWT header `typ` matches. Holder key embedded as `cnf.jwk`. Wire profile: [SD_JWT_VC_PROFILE.md](SD_JWT_VC_PROFILE.md). |
| **Batch Issuance** | OID4VCI 1.0 `proofs.jwt` | Up to `batch_credential_issuance.batch_size` copies, each for a separate holder key; does not by itself establish unlinkability. |
| **Revocation** | IETF Token Status List | `status.status_list` reference; list served as `application/statuslist+jwt`. Byte-level contract: [STATUS_LIST_PROFILE.md](STATUS_LIST_PROFILE.md). |
| **Issuer Trust** | `did:web`, or X.509 `x5c` (HAIP 1.0) | `x5c` when `issuer.certificateChain` is set; see below. |
| **Key Binding** | Public JWK and holder proof | Credentials carry `cnf.jwk`; a consumer checks possession via KB-JWT. Older `cnf.jkt` credentials need a separate compatibility decision. |
| **Crypto** | ECDSA P-256 (ES256) | NIST P-256 curve support. |

## 2. Wallet evidence and candidates

| Wallet | Evidence at the checked revision |
|---|---|
| walt.id Wallet API 2, version 1.3.3 | **Not passed** on 2027-01-01 against `6c2dcaf` (unmodified issuer, local HTTPS, headless wallet service). The wallet stops before the token request because `/.well-known/oauth-authorization-server` returns 404. **Passed** the same day on `9934148`, the commit of draft [#91](https://github.com/askmi-dev/vericred/pull/91), which is not merged. See the [run record](qa/WALTID_WALLET_RUN_2027-01-01.md). |
| walt.id mobile and web wallets | No issuance run recorded. |
| EUDI Wallet (Reference App) | No issuance run recorded. |
| Sphereon | No issuance run recorded. |
| Lissi | No issuance run recorded. |

Earlier “Full” and “Partial” labels were not backed by a run with wallet version,
issuer commit, date and environment. Record these fields plus trust setup,
credential profile, outcome, and sanitized failures for each test. The loopback
[paired status comparison](https://github.com/askmi-dev/vericred/blob/ac7aa1bbc4452c44a00335980347382956fc2bb2/docs/qa/PAIRED_MITCH_STATUS_2026-12-19.md)
is not a wallet test: the OpenWallet Foundation reference library checked the new
profile and revocation, whereas the pinned miTch status resolver did not read
VeriCred's list.

## 3. How to Issue to a Real Wallet

1.  **Configure Issuer URL**: Ensure your `vericred.config.json` has a public-facing `issuer.url` (or use a tunnel like `ngrok`).
2.  **Open Admin Console**: Navigate to the **Issuance Monitor** (`/console/monitor`).
3.  **Generate Offer**:
    *   Select a **Holder** (Subject) from your database.
    *   Select a **Credential Profile** (e.g., `EmployeeCredential`).
    *   Click the **QR Code box**.
4.  **Scan with Wallet**: Open your mobile wallet app and scan the generated QR code.
5.  **Complete Flow**: The wallet will request the credential using the Pre-Authorized code. Record whether issuance succeeds with the Wallet's exact version and configuration.

## 4. X.509 Certificate Chain (`x5c`)

EUDI wallets trust issuers through certificates from a registrar's CA, not through DIDs. HAIP 1.0 requires the chain in the `x5c` header of SD-JWT VCs and Status List Tokens.

1. Get a certificate for VeriCred's **current issuer public key**. Its subjectAltName must contain `URI:<issuer.url>` or `DNS:<host of issuer.url>`. If the registrar accepts a CSR, create one on the issuer machine:

    ```sh
    ISSUER_URL=https://issuer.yourcompany.com npm run csr -- --org "Your Company GmbH" --country DE
    ```

    It first checks that the deployment at `issuer.url` names itself as `credential_issuer` and publishes this key in its `did.json`, and refuses otherwise. A certificate binds the key to the URL, so it must be the same deployment. (`--skip-url-check` bypasses this, for example when deliberately offline.) It then writes `issuer.csr.pem` for the existing key (it never creates one) with both SANs set from `issuer.url`. It contains no secret. The private key never leaves the process. Use the same `DATA_DIR` as the server. After a production build, `node dist/cli/csr.js` does the same.
2. Save the chain as PEM: issuer certificate first, then intermediates. **Leave the root out**, because wallets already have it as a trust anchor.
3. Set `"issuer": { "certificateChain": "/path/to/chain.pem" }` in `vericred.config.json`.

With a chain configured, `iss` becomes `issuer.url` (it must match the certificate), and every credential and status list carries `x5c`. The private key stays with you. The certificate only vouches for it.

VeriCred checks the chain on every signature and **refuses to sign** if wallets would reject it. Issuance then returns `500 server_error` and `/status` returns `503`. Causes are a key mismatch (for example after key rotation, when you need a new certificate), expiry, wrong order, an included root, or a SAN that doesn't name `issuer.url`. The server log says which one.

## 5. Issuer URL Self-Check

Every URL a wallet uses (credential endpoint, status lists, the certificate SAN) comes from `issuer.url`. OID4VCI requires the metadata's `credential_issuer` to be **identical** to the URL the wallet fetched it from. A deployment with the wrong `ISSUER_URL` fails confusingly. A strict wallet rejects it, and a lenient one sends issuance to the other deployment.

VeriCred checks this and **warns** (it never blocks):
- **On every metadata request:** it compares the requested origin (`X-Forwarded-Host`/`Host`, `X-Forwarded-Proto`) with `issuer.url`. It logs a mismatch and reports it on `/health`:
  `"issuerUrl": { "status": "ok" | "unchecked" | "mismatch", "configured": ..., "observed": ... }`.
  `/health` stays HTTP 200 so platform healthchecks don't restart the service.
- **At startup on Railway:** it compares `RAILWAY_PUBLIC_DOMAIN` with `issuer.url`.

**Railway PR environments** inherit production's variables, including `ISSUER_URL`. Give them their own value and their own volume (own `DATA_DIR`, own issuer key):

```text
ISSUER_URL=https://${{RAILWAY_PUBLIC_DOMAIN}}
```

For registrar certificates, use a **persistent** sandbox hostname, not a temporary PR environment. The certificate is tied to both the key and the URL.

## 6. Common Interoperability Issues

### "Invalid Format" or "Unsupported Type"
Some older wallets expect `vc+sd-jwt` instead of the modern `dc+sd-jwt`.
*   **Next check:** Confirm the wallet and issuer agree on format and `vct`; the current issuer profile uses `dc+sd-jwt`. Do not assume a configuration-only migration for old credentials.

### "Unable to resolve DID"
Real wallets need to resolve your `did:web` identifier to verify your signature.
*   **Fix**: Ensure your `/.well-known/did.json` is reachable from the public internet and served over HTTPS. If testing locally, use `ngrok` and update the `issuer.url` in config.

### "Proof Validation Failed"
The wallet sends a proof-of-possession JWT. If it fails:
*   Check the **Issuance Monitor** logs.
*   Ensure the wallet is using `ES256` for its proof, with an EC P-256 public key in the header `jwk` (no private members) and a correct device clock (`iat` at most 30 s ahead, 300 s old). Rules: [SD_JWT_VC_PROFILE.md](SD_JWT_VC_PROFILE.md#holder-proof-oid4vci-proof-jwt-42).
*   Verify that the `nonce` in the wallet's proof matches the one issued in the offer.

## 7. Debugging Tools

*   **OID4VCI Trace**: Check the server console logs for `[proof]` and `[issuer]` messages.
*   **SD-JWT Tool**: Use [sd-jwt.js](https://sd-jwt.js.org/) to deconstruct and verify the tokens issued by VeriCred.
*   Inspect real credentials only with trusted local tooling; never paste credentials, disclosures, keys or tokens into public debugging sites.
