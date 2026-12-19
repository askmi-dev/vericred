# VeriCred → miTch status-list comparison, 2026-12-19

- VeriCred main: `6c2dcaf268149d319d7c1287fd01a22d237d963b` plus this isolated comparison fixture.
- miTch master: `cb92c12f7687e56ecadd1153980ca4a5ef28c8c1`, unchanged.
- Node 24, locked VeriCred npm dependencies. Vitest: 1 test / 1 file passed.
- A loopback-only VeriCred server with temporary storage issued one fictional Adult AgeCredential via the ordinary offer, token and credentials routes. Existing reference-library path checked the same credential before and after the normal store revocation. No account data, production, Railway, deploy, browser, or hosted verifier was involved.

| Check | Before revocation | After revocation |
| --- | --- | --- |
| Independent OpenWallet Foundation reference library | Valid, age predicate true | Rejected as status invalid |
| miTch SDJWTStatusResolver, fresh instance per phase | DENY / STATUS_SOURCE_UNAVAILABLE | DENY / STATUS_SOURCE_UNAVAILABLE |
| miTch mocked boundary records around real loopback fetch | One shared-list GET, no body | One shared-list GET, no body |

The miTch checks cover the actual status resolver, not the full presentation verifier. The probe constrains fetches to the exact approved loopback URI without query or fragment. It does not show real hosting or retention behavior and does not prove metadata anonymity. A fresh resolver isolates wire-format compatibility from caching. This confirms [miTch #400](https://github.com/Late-bloomer420/miTch/issues/400) for these revisions; it does not close it or certify interop.

Use this evidence branch (the fixture is opt-in). In a clean checkout with no local environment file, run `npm ci` on Node 24, then:
```sh
MITCH_CHECKOUT=/absolute/path/to/clean/pinned/miTch \
  node_modules/.bin/vitest run src/oid4vci/__tests__/paired-mitch-status.test.ts
```

## Remaining review and staging gates

- The December 11 HAIP and December 15 documentation targets from the
  December 18 report are past; this comparison does not close either. The
  HSM/PKCS#11 item ([#28](https://github.com/askmi-dev/vericred/issues/28))
  also remains open after the December 18 target. No dates were moved.
- No repeatable practice run with walt.id, Sphereon or the EUDI reference
  wallet is attached. The two-repo result is a resolver comparison, not
  independent mobile-wallet acceptance or end-to-end miTch verification.
- Railway restart acceptance ([#31](https://github.com/askmi-dev/vericred/issues/31))
  remains open. PR previews do not establish which isolated staging service is
  approved for synthetic data or whether it is pinned to current main.
  A restart run needs a dedicated synthetic-only target and persistent test
  volume, with issuance/consent/revocation state compared before and after the
  restart. No Railway restart, volume write, environment edit or deploy was done.
