# Research: Biometric seed recovery for wallets — context for VeriCred (2026-12-15)

> Source: Haghighatkhah & Mosharraf, "Biometric authentication system for deterministic digital wallets: aiming to reduce the reliance on mnemonic phrases", Multimedia Tools and Applications (2026) 85:800, DOI 10.1007/s11042-026-21960-w. Open access.
> Scope: research note for wallet-recovery context around the VeriCred ↔ miTch interface (#86, #80). No issuer-side implementation claim.

## Why this matters to VeriCred

VeriCred is an issuer gateway (SD-JWT-VC); it never holds wallet keys. But pilot success depends on the wallet side having usable, secure **key recovery**, because a wallet that cannot recover keys loses the credentials VeriCred issued (cf. #69, offline backup/restore; the paper's related-work section documents why seed-phrase recovery is the top mainstream-adoption barrier for wallets).

## Key points from the paper

- Replaces 12/24-word mnemonics with: fingerprint + facial attributes (gender, dominant emotion) + ≥13-char passphrase + one BIP-39 word → Argon2id + HKDF → 128-bit stateless seed (~100 bits practical entropy, per the authors).
- Stateless: no biometric templates or encrypted keys stored locally.
- Honest failure evidence: fingerprint EER 6.57% under realistic conditions; emotion misclassification 8.5–14%; no liveness/PAD; no fuzzy extractor yet.

## Implications for VeriCred

1. **Pilot onboarding UX (#85, #80):** assume wallet-side recovery via passphrases/biometrics-assisted flows, not seed-phrase transcription. Issuer docs (WALLET_INTEROP_GUIDE) should not assume users manage mnemonics.
2. **Recovery ≠ revocation:** if a wallet is recovered from biometrics+passphrase, issued SD-JWT-VCs and status-list entries are unaffected — good — but VeriCred must keep treating wallet-loss/recovery events as a support scenario (nonce-consumed credential-loss window, #75/#69).
3. **Citation pool:** Argon2id/RFC 5869 HKDF derivation, per-factor entropy accounting (biometric entropy = -log2 FMR), and the fuzzy-extractor literature are useful for security sections of issuer docs and eIDAS readiness (#77) if recovery ergonomics ever enter the compliance narrative.

## Status

- Document only. No changes to issuer code or profiles.
- Full project-specific analysis lives in the miTch repo: Late-bloomer420/miTch docs/research/BIOMETRIC_WALLET_SEED_RESEARCH_2026-12-15.md
