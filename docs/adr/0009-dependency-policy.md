# ADR-0009: Dependency policy

Status: Accepted (M0, 2026-12-04)

## Decision
* Every dependency is justified in the ADR or crate documentation that introduces it.
* Cryptographic crates are pinned to exact versions (`=x.y.z`) in the workspace manifest and
  upgraded deliberately (changelog review, tests, benchmarks).
* `Cargo.lock` is committed.
* `cargo audit` (RustSec) and `cargo deny check` (advisories, licenses, bans, sources; config in
  `deny.toml`) must pass; both run in `infrastructure/scripts/check.sh` and CI.
* No convenience dependencies in libraries (e.g. no `thiserror`; errors are hand-written).

## M0 dependencies
| crate | used by | why |
|---|---|---|
| sha3 | qorion-crypto | key commitments (SHA3-256) |
| zeroize | crypto crates | zeroize secret buffers |
| ed25519-dalek, ml-dsa, slh-dsa, ml-kem | provider-rust | algorithm implementations |
| getrandom, rand_core | provider-rust | OS randomness for the RustCrypto APIs |
| aws-lc-rs | provider-aws-lc | second implementation (differential testing) |
| serde, serde_json | EXP-001 harness | benchmark output only |
