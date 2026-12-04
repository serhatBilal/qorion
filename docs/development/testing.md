# Testing methodology

| level | what | where |
|---|---|---|
| unit | identifiers, encodings (round trip, truncation, trailing bytes, wrong tag/version/algorithm/length), policy construction, domain separation, statistics | `#[cfg(test)]` modules |
| conformance | the same behavioural and negative suite for every provider: key sizes, sign/verify, tampered payloads and signatures, all-zero/all-one signatures, wrong keys, wrong algorithm ids, kind checks, policy downgrade, raw-signature forgery, partial hybrid, stripping, KEM implicit rejection | `qorion_crypto::conformance` (feature `conformance`), called from `crates/*/tests/conformance.rs` |
| differential | AWS-LC vs RustCrypto: identical public keys from identical seeds, cross-verification 0 B–16 KiB, agreeing rejections, Ed25519 non-canonical `S`, hedged ML-DSA, ML-KEM interop both ways | `crates/qorion-crypto-provider-aws-lc/tests/differential.rs` |
| harness | smoke-profile run of the EXP-001 worker for both providers | `experiments/EXP-001-signature-benchmark/src/main.rs` tests |
| mutation (manual, M0) | disabling security checks must fail tests; results in ADR-0006 | — |

Rules: library code must not panic on input (clippy denies `unwrap`, `expect`, `panic`,
indexing and unchecked arithmetic outside tests); a test is reported as passed only if it ran.

Planned: known-answer tests from NIST ACVP and Wycheproof through QORION's interfaces;
`proptest` for encodings; `cargo-fuzz` targets for every decoder (M1); CI on every push.
