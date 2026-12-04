# Changelog

## M0.1: EXP-001 first full run (unreleased)

### Added
* `results/EXP-001/2026-12-04`: full-profile run (raw samples, summaries, report, SVG charts).
* EXP-001 analysis and hypothesis evaluation in `docs/experiments/EXP-001.md`.
* Harness: SVG dot-plot charts; environment recorded before the output directory is created.
* Research: GitHub repository advisories and upstream test vectors for the crypto dependencies.

## 0.0.1: M0 foundations (unreleased)

### Added
* Cargo workspace (Rust 1.97.1 pinned, edition 2024), Apache-2.0 license, strict lint set.
* `qorion-crypto`: `AlgorithmId`/`AlgorithmKind`, canonical versioned encoding of keys,
  signatures, ciphertexts, envelopes and policy keys; `SignatureProvider`, `KemProvider`,
  `PreparedSigner`; `SignaturePolicy` with strict AND hybrid Ed25519+ML-DSA-65 (experimental),
  key commitment and domain-separated component messages; zeroizing, redacted secret types;
  provider-independent conformance suite.
* `qorion-crypto-provider-rust`: Ed25519, ML-DSA-65, SLH-DSA-SHA2-192s/f, ML-KEM-768.
* `qorion-crypto-provider-aws-lc`: Ed25519, ML-DSA-65; differential tests against RustCrypto,
  ML-KEM-768 interoperability tests.
* EXP-001 harness (`exp001`): process-isolated workers, raw samples, summaries, environment
  record, Markdown report.
* Documentation: architecture, cryptographic architecture, 9 ADRs, RFC-0001, encoding and
  identifier registry, threat model, provider survey, EXP-001 plan, development docs.
* Tooling: `infrastructure/scripts/check.sh`, `deny.toml`, GitHub Actions workflow.
