# System architecture

Status: M2 in progress. The cryptography SDK, the EXP-001/EXP-003 harnesses, the M1 protocol
crates (codec, hashing, Merkle, primitives, transaction) and the M2 state-machine crates
(block, state, runtime, storage, node, CLI) exist. Storage uses plain files, not RocksDB
(ADR-0012).

## Products and boundaries

* **Product B: QORION Cryptography SDK** (`qorion-crypto` + providers). Independently usable;
  depends on no blockchain crate. Exists now.
* **Product A: QORION Blockchain** (all other crates and apps). Depends on the SDK only through
  the `qorion-crypto` traits and types, never on a concrete provider (the node binary chooses
  the provider at start-up). M1 and M2 crates exist, including a single-node chain.

Rules enforced by the dependency graph:
1. `qorion-crypto` depends on no other QORION crate.
2. Providers depend only on `qorion-crypto` (+ their implementation crates).
3. Domain crates (transaction, block, state, consensus) depend on `qorion-crypto`, never on a
   provider.
4. Consensus-critical crates have no networking, storage or async runtime dependency;
   consensus must be testable as a pure state machine.
5. Experiments may depend on anything; nothing depends on experiments.

## Current dependency graph (M2, protocol crates)

```text
qorion-runtime ── qorion-block, qorion-state, qorion-transaction, qorion-crypto
qorion-state ──── qorion-transaction, qorion-merkle, qorion-hashing, qorion-primitives
qorion-block ──── qorion-transaction, qorion-merkle, qorion-hashing, qorion-primitives
qorion-transaction ── qorion-primitives ── qorion-codec, qorion-crypto
 ├── qorion-merkle ── qorion-hashing ── qorion-codec, sha3
 ├── qorion-hashing
 ├── qorion-codec          (no dependencies)
 └── qorion-crypto         (providers only as dev-dependencies, for tests)

qorion-exp001 (experiment binary)
 ├── qorion-crypto-provider-rust ── qorion-crypto
 │      └── ed25519-dalek, ml-dsa, slh-dsa, ml-kem, getrandom, rand_core, zeroize
 ├── qorion-crypto-provider-aws-lc ── qorion-crypto
 │      └── aws-lc-rs, zeroize
 ├── qorion-crypto ── sha3, zeroize
 └── serde, serde_json
```

## Intended structure and milestones

| milestone | adds | exit criterion (summary) |
|---|---|---|
| **M0** (this) | `qorion-crypto`, two providers, EXP-001 harness, docs, ADRs | tests, lint, audit pass; harness runs |
| M0.1 | EXP-001 execution and report | full profile run, report with tables and graphs |
| M1 | `qorion-primitives`, `qorion-codec`, `qorion-hashing`, `qorion-merkle`, `qorion-transaction`; RFC-0002 transaction format; EXP-002, EXP-003 | canonical encoding fuzzed; signed transactions with replay protection |
| M2 | `qorion-block`, `qorion-state`, `qorion-storage` (RocksDB evaluation), `qorion-runtime`, single-node `qorion-node`, `qorion-cli` | deterministic single-node chain, crash-recovery tests |
| M3 | `qorion-network` (TLS 1.3 over TCP with rustls, hybrid-authenticated peers; ADR-0013, RFC-0005), permissioned multi-node devnet with one sealing authority | block/tx propagation, message validation; EXP-007 |
| M4 | `qorion-consensus` (BFT research and implementation); EXP-004 | documented fault model, safety tests |
| M5 | `qorion-api`, `qorion-explorer`, `qorion-faucet`, public testnet | external security review before any testnet claim |

No token, mining, smart contracts or mainnet are planned in these milestones.
