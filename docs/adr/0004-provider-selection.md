# ADR-0004: RustCrypto as primary provider, AWS-LC for differential testing (provisional)

Status: Accepted, provisional (M0, 2026-12-04). Re-evaluated before any testnet.

## Context
Candidates surveyed (crates.io, 2026-12-04; details in `docs/research/pqc-rust-providers.md`):
RustCrypto `ml-dsa` 0.1.2, `slh-dsa` 0.2.0, `ml-kem` 0.3.4; `aws-lc-rs` 1.19.0; `fips203/204/205`
0.5.0 (integritychain); `libcrux-ml-dsa` 0.0.12; `pqcrypto-mldsa` 0.1.2; `oqs` 0.11.0.

## Decision
* **Primary provider: RustCrypto** (`ed25519-dalek` 3.0.0, `ml-dsa`, `slh-dsa`, `ml-kem`): pure
  Rust (no C toolchain), covers every algorithm in EXP-001 including SLH-DSA, Apache-2.0/MIT,
  actively maintained (releases in Oct–Dec 2026). The PQC crates state they have **never been
  independently audited**.
* **Second provider: AWS-LC via `aws-lc-rs`** (non-FIPS build) for Ed25519 and ML-DSA-65: an
  independent implementation for differential testing and a second EXP-001 data point. SLH-DSA
  is not exposed by `aws-lc-rs` 1.19.0; ML-KEM cannot be imported from the FIPS 203 seed form, so
  it is used for KEM interoperability tests only.
* Not selected now: `fips20x` (much smaller user base; candidate for a third differential
  implementation), `libcrux-ml-dsa` (0.0.x; upstream states parts are formally verified; worth
  tracking),
  `pqcrypto-*`/`oqs` (C bindings to PQClean/liboqs; liboqs advises against production use).

## Consequences
* Neither provider is audited or certified by QORION. AWS-LC has FIPS 140-3 validated modules for
  specific versions/configurations; our build is not one, and QORION makes no FIPS claim.
* Selection for production requires: errata review of FIPS 203/204/205, ACVP/Wycheproof vectors
  run against each provider, and an external review (`SECURITY.md`).
