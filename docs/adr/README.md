# Architecture Decision Records

Every important architectural decision is recorded here (format: context, decision,
consequences, status). An accepted ADR is changed only by a new ADR that supersedes it.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-monorepo-and-incremental-scope.md) | Cargo workspace monorepo; only the current milestone's crates exist | Accepted |
| [0002](0002-toolchain-pin.md) | Pinned Rust toolchain 1.97.1, edition 2024 | Accepted |
| [0003](0003-crypto-abstraction.md) | Algorithm-independent crypto SDK; raw providers, policy layer for protocol use | Accepted |
| [0004](0004-provider-selection.md) | RustCrypto as primary provider, AWS-LC for differential testing (provisional) | Accepted (provisional) |
| [0005](0005-identifiers-and-encoding.md) | QORION algorithm identifiers and a canonical binary encoding; no JSON/serde for consensus data | Accepted |
| [0006](0006-strict-hybrid-policy.md) | Strict AND hybrid policy with key commitment and domain separation (experimental) | Accepted (experimental) |
| [0007](0007-algorithm-parameters.md) | ML-DSA-65 / SLH-DSA-192 parameters, hedged signing, empty context, seed-form secret keys | Accepted |
| [0008](0008-benchmark-methodology.md) | Custom process-isolated benchmark harness with raw samples | Accepted |
| [0009](0009-dependency-policy.md) | Dependency policy: minimal, exact-pinned crypto, cargo-audit and cargo-deny | Accepted |
| [0010](0010-canonical-codec.md) | Hand-written canonical codec for consensus objects (`qorion-codec`) | Accepted |
| [0011](0011-ed25519-validity-rule.md) | One Ed25519 validity rule for consensus (strict: no small-order `A`/`R`; amended 2026-12-04: same rule for key registration) | Accepted |
| [0012](0012-storage-files.md) | Node storage as an append-only block log and state snapshots, standard library only (no database yet) | Accepted |
| [0013](0013-network-transport.md) | Peer transport is TLS 1.3 over TCP (rustls, X25519MLKEM768 only), peers authenticated by hybrid QORION keys bound to the TLS exporter; no libp2p, no async runtime | Accepted |
