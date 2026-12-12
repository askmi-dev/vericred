# Security Policy

## Supported versions

| Version | Supported | Notes |
|---------|-----------|-------|
| 0.1.x   | yes (development) | Pre-release; security fixes land on `main` |

No stable/LTS line exists yet. Security-relevant fixes are released as patch bumps within 0.1.x and announced in release notes.

## Reporting a vulnerability

**Do not open public issues for security problems.**

1. Email **askmi.dev@icloud.com** with subject `[vericred security]`.
2. Include: affected component/route, reproduction steps, impact assessment, and (if possible) a PoC.
3. Acknowledgement within 72 hours; assessment and triage within 14 days.
4. We will coordinate disclosure timing with you. Credit is given on request.

## Issuer key handling

- Signing keys are currently stored in configuration files, loaded at boot (`vericred.config.json` / environment). **Never commit real keys** — the repository accepts only `.env.example` placeholders.
- Keys are rotatable via configuration. Rotation procedure: generate new key → publish new JWKS/`did:web` document → keep old key for verification only → remove after credential expiry.
- **Production / high-assurance deployments must not use software-held keys.** Use an HSM or managed KMS; a pluggable adapter interface is planned (see roadmap). Until then, treat this gateway as dev/demo-grade for issuance trust.
- Compromise of an issuer key: rotate immediately, revoke status-list entries for affected credentials, and disclose to relying parties via the published trust list.

## Security model boundaries

- VeriCred authenticates data source admins and issues credentials; **holder/wallet security and verification are out of scope** (handled by the wallet and verifier components of the AskMI stack).
- PII masking is enabled by default. `PII_ADMIN_MODE` is an explicit override; its use should appear in access logs.
- All external input is validated with Zod schemas; unvalidated request bodies are rejected fail-closed.

## Admin console: output encoding and CSP

Holder records, interop-log messages and credential records can contain text chosen by outsiders (a holder's name in a connected data source, a header in a wallet's proof). The admin console therefore has two independent defences (#49):

- **Escaping:** every server value a console page puts into `innerHTML` passes through one shared `escapeHtml` (`stitch-out/public/assets/console-escape.js`). Proof rejection messages no longer echo wallet input; header values are reduced to plain token characters and truncated.
- **Content-Security-Policy:** console pages are served with a per-response nonce: `script-src 'self' 'nonce-…'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`. An injected `<script>` or `on*=` handler does not run even if escaping were missed. `/admin` and `/console` responses carry a script-free baseline CSP, `nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: same-origin`.

Known allowances: `style-src 'unsafe-inline'` (the Tailwind runtime injects styles), and Google Fonts (`fonts.googleapis.com`, `fonts.gstatic.com`), which also means Google sees admin page loads. Self-hosting the fonts would remove both. The public landing page and the consent page are not covered by this CSP yet.

## DEMO_MODE (unbound credentials)

`DEMO_MODE=true` generates synthetic holders and lets `POST /credentials` issue **without a holder proof**. Such a credential has no `cnf` and is bound to no key, so anyone who holds a copy can present it. It is for local demos only.

Guards (#32):

- **Startup:** with `DEMO_MODE=true` and `NODE_ENV=production`, the gateway refuses to start (`src/server.ts`). The Docker image sets `NODE_ENV=production`.
- **Route:** if `NODE_ENV` becomes `production` at runtime, the anonymous fallback answers `server_error` instead of issuing (`src/oid4vci/issuer.ts`). A request with a valid holder proof is still served.
- **Every unbound issuance** is logged at error level (`[issuer] DEMO_MODE: issuing an UNBOUND credential …`) and written to the interop log as a `warning` with `details.holderBinding: "none"` and `details.demoFallback: true`. Holder-bound issuances carry `holderBinding: "cnf.jwk"`, `demoFallback: false`.

Limits, stated plainly:

- Only the exact string `NODE_ENV=production` is recognised. A missing, misspelled or other value (`prod`, `staging`) does **not** trigger the guards, and the fallback then issues unbound credentials. Run every deployment that issues real credentials with `NODE_ENV=production` and `DEMO_MODE` unset or `false`.
- The interop log keeps only the last 100 entries and is a diagnostic aid, not a durable audit record. The provenance record (#26) does not yet record whether a credential was holder-bound.

## Disclosure policy

- Coordinated disclosure; we ask for up to 90 days before public disclosure of accepted vulnerabilities.
- Well-scoped reports will be credited in release notes (opt-in).
