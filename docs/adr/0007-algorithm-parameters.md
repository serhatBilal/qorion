# ADR-0007: Algorithm parameters, signing mode, context strings and secret-key forms

Status: Accepted (M0, 2026-12-04)

## Decision
* **ML-DSA-65** (FIPS 204, NIST category 3): pure ML-DSA (not HashML-DSA), **hedged** signing
  (fresh 32-byte `rnd` from the OS, FIPS 204 default), **empty context string**. Domain
  separation is done in the message by the policy layer because `aws-lc-rs` does not expose
  the context parameter and identical formatting across providers is required.
* **SLH-DSA-SHA2-192s and -192f** (FIPS 205, category 3, matching ML-DSA-65): both "small" and
  "fast" variants are measured; pure, hedged (`opt_rand` = n fresh bytes), empty context.
* **Ed25519** (RFC 8032, pure): strict verification (canonical `S`, canonical point encodings,
  small-order keys rejected; `ed25519-dalek::verify_strict`). Exact agreement between
  implementations on edge cases is an open research item (see the threat model).
* **ML-KEM-768** (FIPS 203, category 3) for key-establishment research only.
* Secret keys are stored in seed form where the standard defines one: Ed25519 32-byte seed,
  ML-DSA 32-byte ξ, ML-KEM 64-byte d‖z; SLH-DSA uses the FIPS 205 secret key (4n bytes).

## Consequences
* Seeds are small and let independent implementations derive identical keys (verified by the
  differential tests for Ed25519 and ML-DSA-65).
* Hedged signing makes signatures non-deterministic; tests compare verification results, not
  signature bytes (except Ed25519, which is deterministic).
