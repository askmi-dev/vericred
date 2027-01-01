# External wallet run: walt.id Wallet API 2, 2027-01-01

| Run | Issuer commit | Result |
|---|---|---|
| 1 | `6c2dcaf` (main) | **Not passed.** No credential reached the wallet. |
| 2 | `9934148` (draft [#91](https://github.com/askmi-dev/vericred/pull/91), not merged) | **Passed.** One holder-bound credential stored. |

Main still fails until [#91](https://github.com/askmi-dev/vericred/pull/91) is merged. Everything up to "Second run" describes run 1.

| Field | Value |
|---|---|
| Date | 2027-01-01, 17:21:38 UTC (an earlier attempt at 17:19:53 UTC failed the same way) |
| Wallet | walt.id Wallet API 2, version 1.3.3, unmodified official image `waltid/wallet-api2:1.3.3` |
| Image digest | `sha256:9217ef72a68a03d47220da8aca64f7306fad24b5df8c99b1fe3592f23305f879` |
| Issuer | VeriCred `6c2dcaf268149d319d7c1287fd01a22d237d963b` (main), no source changes |
| Issuer runtime | Node 22.24.0, `node dist/server.js`, `NODE_ENV=production`, `DEMO_MODE=false`, file-backed offer store |
| Host | Ubuntu 24.04.5, cloud container; wallet and issuer on the same host |
| Transport and trust | HTTPS at `https://issuer.vericred.test` (hosts entry), certificate from a private test CA added to the wallet's Java trust store |
| Profile | `AgeCredential`, `dc+sd-jwt`, pre-authorized code, `did:web` issuer, no `x5c` |
| Wallet settings | Loopback fetches allowed, default attestation provider removed; one P-256 key |
| Data | One fictional adult holder |

## What happened

1. `POST /offer` produced an offer. The wallet received the unchanged offer link through its `credentials/receive` call.
2. The wallet read `/.well-known/openid-credential-issuer` (200).
3. It requested `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`. Both returned 404.
4. It stopped with "Failed to resolve authorization server metadata". It never called `/token` or `/credentials` and stored no credential.

VeriCred publishes `token_endpoint` only inside the issuer metadata. This wallet does not use it from there.

## Diagnosis beyond the first failure

These two follow-up runs are **not interop evidence**. A test proxy answered requests that VeriCred cannot answer today, to find out what else would block this wallet.

| Added by the proxy | Outcome |
|---|---|
| Authorization server metadata | Token issued. `/credentials` then returned 400 `invalid_proof`, "Proof JWT missing nonce": the wallet ignores the `c_nonce` in the token response, and the metadata names no `nonce_endpoint`. |
| Authorization server metadata, `nonce_endpoint`, and a `/nonce` route returning VeriCred's own `c_nonce` | The wallet stored one holder-bound `AgeCredential`. |

For this wallet and profile, no third blocker appeared. OID4VCI 1.0 section 7 says an issuer that requires `c_nonce` in proofs must offer a Nonce Endpoint; section 6.2 does not list `c_nonce` in the token response.

## Second run, on the pull request commit

Draft [#91](https://github.com/askmi-dev/vericred/pull/91) adds authorization server metadata and a nonce endpoint. The setup matches run 1, with these differences:

| Field | Value |
|---|---|
| Time | 2027-01-01, 17:27:20 UTC |
| Issuer | `993414859113e11dea803b4b48c24d42f075c465`, built from a clean checkout, new keys and empty state |
| Wallet | Same image digest, new wallet and key |
| Shim | None. VeriCred has no TLS of its own, so a local TLS terminator sits in front of it, as in run 1. It recorded the traffic and passed every response through unchanged. |

The wallet read both metadata documents, then called `/token`, `/nonce` and `/credentials`. All returned 200, and the wallet lists one `dc+sd-jwt` credential from `did:web:issuer.vericred.test`. Using the same offer again returned `invalid_grant`.

## Not covered

- A phone, an app, a QR scan, or a public HTTPS deployment. This is walt.id's wallet service, driven through its HTTP API.
- Checking the issuer signature against `did:web`, revocation status, presentation, or batch issuance in the wallet.
- EUDI, Sphereon, Lissi, and other walt.id wallets or versions.

The [sanitized request record](WALTID_WALLET_RUN_2027-01-01.json) has both runs and the two diagnostics. Codes, tokens, nonces, keys and the credential are removed.

## Repeat the run

1. Build VeriCred at the commit above and start it with an empty `DATA_DIR`, one fictional holder in `holders.json`, `fieldMappings.dateOfBirth`, and `ISSUER_URL` set to an HTTPS name that reaches it.
2. Start the image with walt.id's sample `config/` from tag `v1.3.3`. If the issuer is local, set `allowLoopback = true` in `network-fetch-guard.conf` and add the test CA to the Java trust store.
3. Create a wallet (`POST /wallet`) and a key (`POST /wallet/{id}/keys/generate` with `{"backend":"jwk","keyType":"secp256r1"}`).
4. Create an offer (`POST /offer`) and pass its `offer_uri` as `offerUrl` to `POST /wallet/{id}/credentials/receive`.
5. Check `GET /wallet/{id}/credentials`. A pass needs one stored credential with no proxy help.
