# QORION

Open-source, research-driven blockchain infrastructure built around post-quantum cryptography
and cryptographic agility, written in Rust.

> **Status: closed, not maintained (2026-12-05).** Development stopped during M3; the code is
> published as is, for reading and reuse under the license. Issues and pull requests are not
> expected to be answered. What exists: an
> algorithm-independent post-quantum cryptography SDK with two providers, a
> conformance/negative/differential test suite and third-party vectors; benchmark harnesses and
> results (EXP-001, EXP-003, EXP-005 to EXP-008); the canonical codec, protocol hashing, Merkle
> trees and the version-1 transaction format (RFC-0002); the block format, account state with
> a sparse Merkle commitment, a deterministic state transition with key rotation (RFC-0003,
> RFC-0004), crash-safe file storage and a single-node chain; and, from M3, a **permissioned
> devnet network** (RFC-0005): TLS 1.3 with X25519MLKEM768 only, peers admitted by hybrid
> Ed25519 + ML-DSA-65 signatures over the TLS exporter, per-peer rate and memory limits,
> and blocks sealed by a single authority. All of it is driven by the `qorion` command-line tool (devnet use only).
> **No consensus (one authority seals blocks), no public network, token or testnet exists.**
> Nothing has been audited. QORION is not "quantum-proof"; it uses post-quantum
> (quantum-resistant) algorithms standardised by NIST, implemented by third-party libraries.

## Products

* **QORION Cryptography SDK** (`crates/qorion-crypto*`): algorithm identifiers, canonical
  encodings, provider interfaces, signature policies including an experimental strict hybrid
  Ed25519 + ML-DSA-65 policy. Usable without the blockchain.
* **QORION Blockchain**: account-based chain with post-quantum transaction signatures, planned
  from M1 onwards (`docs/architecture/overview.md`).

## Algorithms (M0)

| algorithm | standard | providers |
|---|---|---|
| ML-DSA-65 | FIPS 204 | RustCrypto `ml-dsa`, AWS-LC |
| SLH-DSA-SHA2-192s / -192f | FIPS 205 | RustCrypto `slh-dsa` |
| ML-KEM-768 | FIPS 203 | RustCrypto `ml-kem` (AWS-LC: interoperability tests) |
| Ed25519 (classical baseline) | RFC 8032 | `ed25519-dalek`, AWS-LC |
| Ed25519 + ML-DSA-65 (experimental hybrid, both required) | RFC-0001 | both |

Implementing a FIPS algorithm does not make anything FIPS validated; QORION makes no FIPS claim.

## Repository

```text
crates/qorion-crypto                 interfaces, identifiers, encodings, policies (no primitives)
crates/qorion-crypto-provider-rust   RustCrypto + ed25519-dalek provider
crates/qorion-crypto-provider-aws-lc AWS-LC provider (differential testing)
crates/qorion-codec                  canonical binary encoding (ADR-0010)
crates/qorion-hashing                domain-separated SHA3-256
crates/qorion-merkle                 RFC 9162-shaped Merkle trees and inclusion proofs
crates/qorion-primitives             chain id, account id, nonce, height, amount
crates/qorion-transaction            transaction format v1 (RFC-0002), RotateKey (RFC-0003)
crates/qorion-block                  block format v1 (RFC-0003)
crates/qorion-state                  accounts, sparse Merkle state root and proofs, overlay (RFC-0003, RFC-0004)
crates/qorion-runtime                genesis and the deterministic state transition (RFC-0003)
crates/qorion-storage                append-only block log, state snapshots (ADR-0012)
crates/qorion-node                   single-node chain: produce, import, crash recovery
crates/qorion-network                permissioned devnet network: TLS 1.3 + hybrid peer auth, sealed blocks (RFC-0005, ADR-0013)
crates/qorion-cli                    `qorion` tool: keys, genesis, transactions, node and devnet commands
experiments/EXP-001-signature-benchmark   signature benchmark harness (binary `exp001`)
experiments/EXP-003-transaction-overhead  transaction/block overhead harness (binary `exp003`)
experiments/EXP-006-sparse-state-commitment  state commitment cost harness (binary `exp006`)
experiments/EXP-007-devnet-network     devnet network cost harness (binary `exp007`)
experiments/EXP-008-malicious-peer     malicious admitted peer, before/after limits (binary `exp008`)
experiments/bench-common             statistics, environment record, frequency monitoring
docs/{architecture,adr,rfc,protocol,security,research,experiments,development}
fuzz/                                cargo-fuzz targets (nightly, separate workspace)
test-vectors/                        third-party vectors (Wycheproof, speccheck, NIST ACVP) with provenance
infrastructure/scripts/check.sh      all quality gates
```

## Build and test

Requirements: rustup (toolchain pinned to 1.97.1 by `rust-toolchain.toml`), cmake and a C
compiler (for AWS-LC). See `docs/development/setup.md`.

```sh
cargo test --workspace --all-features
infrastructure/scripts/check.sh          # fmt, clippy -D warnings, tests, cargo audit, cargo deny
cargo run --release -p qorion-exp001 -- run --profile full --out results/EXP-001/<date>
```

A local single-node chain (devnet only: secret key files are not encrypted):

```sh
alias qorion="cargo run -q --release -p qorion-cli --"
qorion key generate --policy ml-dsa-65 --out alice        # prints alice's account id
qorion key generate --policy ml-dsa-65 --out bob
qorion genesis --chain-id 1 --account alice.pub=1000 --out genesis.bin
qorion init --dir chain --genesis genesis.bin
qorion tx create-account --key alice --chain-id 1 --nonce 0 --valid-until 100 --new-key bob.pub --out t1
qorion tx transfer --key alice --chain-id 1 --nonce 1 --valid-until 100 --to <bob id> --amount 5 --out t2
qorion produce --dir chain t1 t2
qorion verify --dir chain --provider aws-lc               # replay from genesis with the other provider
```

A networked devnet (RFC-0005): each node needs a **hybrid** key, and every node shares one
network file that lists all of them and names the authority:

```sh
qorion key generate --policy hybrid --out n0              # prints n0's id (account=...)
qorion key generate --policy hybrid --out n1
printf 'authority %s\npeer %s 127.0.0.1:7000 n0.pub\npeer %s 127.0.0.1:7001 n1.pub\n' \
  <n0 id> <n0 id> <n1 id> > devnet.net
qorion init --dir d0 --genesis genesis.bin && qorion init --dir d1 --genesis genesis.bin
qorion run --dir d0 --net devnet.net --key n0 --block-interval-ms 500 &   # the authority
qorion run --dir d1 --net devnet.net --key n1 &                           # a follower
qorion submit --dir d1 t2              # enters at d1, sealed by d0, imported by d1
```

## Documentation

Architecture `docs/architecture/` · decisions `docs/adr/` · hybrid design
`docs/rfc/RFC-0001-hybrid-signatures.md` · transaction format
`docs/rfc/RFC-0002-transaction-format.md`, `docs/rfc/RFC-0003-block-state-transition.md`, `docs/rfc/RFC-0004-state-commitment.md`, `docs/rfc/RFC-0005-devnet-network.md` · encodings and identifiers `docs/protocol/` · threat
model `docs/security/threat-model.md` · provider survey and M3 transport comparison `docs/research/` · EXP-001
`docs/experiments/EXP-001.md` · `CONTRIBUTING.md` · `SECURITY.md` · `CHANGELOG.md`.

## License

Apache License 2.0 (`LICENSE`).
