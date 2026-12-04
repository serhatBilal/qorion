# Changelog

## M1 (in progress, unreleased)

### Fixed
* **Consensus split on Ed25519 edge cases** (EXP-002): AWS-LC accepted small-order public keys
  and nonce points that RustCrypto rejects. One validity rule (ADR-0011), enforced in the AWS-LC
  provider with `curve25519-dalek`; conformance test for every provider.

### Added
* `qorion-codec`: hand-written canonical binary encoding, bounds before allocation, total
  decoding; deterministic canonicality checker (feature `fuzzing`). ADR-0010.
* `qorion-hashing`: domain-separated SHA3-256 with a domain registry.
* `qorion-merkle`: RFC 9162-shaped Merkle trees, inclusion proofs and verification.
* `qorion-primitives`: `ChainId`, `AccountId` (= key commitment), `Nonce`, `Height`, `Amount`.
* `qorion-transaction`: transaction format v1 (Transfer, CreateAccount), signing through the
  policy layer, stateless validation, nonce/expiry replay checks. RFC-0002.
* Protocol docs: `codec.md`, `hashing.md`, `merkle.md`, `transaction.md`.
* EXP-001 harness: verification over a pool of distinct signatures.
* `fuzz/`: cargo-fuzz targets (signed transaction, body, crypto objects, Merkle verification,
  Ed25519 provider agreement), seed generator, CI smoke job; first run 56.7 M executions, no failure.
* Third-party PQC vectors (`test-vectors/`): Wycheproof ML-DSA-65 and ML-KEM-768, NIST ACVP
  SLH-DSA-SHA2-192s/192f (selection script `infrastructure/scripts/extract-acvp-slhdsa.py`);
  all pass, both providers agree on ML-DSA. `KemProvider::derive_kem_public_key` (needed for
  seed-based KEM vectors; in the conformance suite).
* EXP-002: ed25519-speccheck and Wycheproof vectors through both providers.
* `experiments/bench-common` (shared measurement code); EXP-003 harness and first full run
  (`results/EXP-003/2026-12-04`): block space, not CPU, limits post-quantum throughput; the
  Merkle leaf hash is the largest non-signature validation cost.

## M0.2: EXP-001b repeatability (unreleased)

### Added
* Harness: CPU frequency / temperature / thermal-throttle monitoring per worker;
  `--require-fixed-frequency`; `exp001 compare` (between-run variation); `exp001 sigvar`
  (verification cost over distinct signatures and keys).
* `infrastructure/scripts/cpufreq-pin.sh` (pin / restore / status; root, not persistent).
* `results/EXP-001b/2026-12-04`: three full runs at 2.6 GHz, signature- and layout-variation data.

### Findings
* Between-run CV of medians: 0.19 % median at a fixed frequency; zero thermal throttling.
* SLH-DSA verification cost varies 8.5–9.9 % between signatures; RustCrypto Ed25519
  verification varies up to 21 % between processes with ASLR, 1.2 % without.
* EXP-001's open +93 µs SLH-DSA-192f policy-vs-raw difference is explained (per-signature cost).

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
