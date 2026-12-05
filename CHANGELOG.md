# Changelog

## Project closed (2026-12-05)
Development stopped during M3. The repository is published as is and is not maintained.
Nothing was released, and nothing has been audited. The open items in
`docs/security/threat-model.md` stay open.

## M2 and M3 (unreleased)

### Added (M3)
* `qorion-network` (RFC-0005), the first M3 code:
  * TLS 1.3 over TCP with rustls 0.23.48, X25519MLKEM768 only, ephemeral raw public keys;
  * Hello authentication: a hybrid signature over the TLS exporter, checked against the
    network file;
  * frames with per-type maximums checked before buffering;
  * authority-sealed blocks, mempool, push-then-pull block sync, and a service with
    reader/writer threads per peer.
  
  Tests: four-node propagation, a restarted follower syncing 40 blocks, refused strangers,
  other chains and wrong dial directions, a follower's forged seal, a classical-only TLS
  client, and every Hello rejection path. Mutation check: 6 of 7 security checks are caught;
  the 7th is equivalent (a SHA3-256 collision would be needed).
* Storage: block records carry a certificate (the seal) next to the block (`QBK2`). Logs
  written by earlier builds are reported as corrupt, not misread. Hash domains `p2p-auth` and
  `block-seal` added.
* ADR-0013 (accepted by the maintainer): TLS 1.3 over TCP with rustls, X25519MLKEM768 only,
  peers admitted by a hybrid signature over the TLS exporter; libp2p and Protobuf dropped
  from the plan.
* RFC-0005 draft: permissioned devnet network (static peer file, Hello authentication, frames
  and limits, authority-sealed blocks, mempool, sync), with its fault model stated (not
  consensus). EXP-007 hypotheses registered before implementation.

* **Per-peer limits** (RFC-0005 §6–§7) and **EXP-008** (a malicious admitted peer, before
  and after). Before the limits:
  * a forged-transaction flood slowed the victim's block import from 27 ms to 202 ms;
  * a stale-block replay grew memory by 4.3 GiB, and imports took 13.7 s;
  * a GetBlocks flood queued 1 GiB;
  * one funded account filled every mempool.

  After the limits, each scenario costs at most 37 MiB, and propagation stays at 26–30 ms.
  Hypotheses accepted: B1, B3, B4 and L1 to L4. **Rejected:**
  * B2's delay part: the version-1 rule already dropped the flooding peer after one burst;
  * L5: the registered sync run was 1.40× slower; three alternating repeats per variant show
    no difference.

  Limits: token buckets per message type and a 4 MiB inbound credit, both by backpressure; a
  64 MiB outbound cap; GetBlocks served one batch at a time; stale blocks checked against the
  last 256 ids in memory; one transaction per (sender, nonce).
* **EXP-007 evaluated** (`results/EXP-007/2026-12-05/`).
  * Accepted:
    * H1: peer connection with TLS 1.3, X25519MLKEM768 and hybrid Hellos takes 0.94 ms;
    * H2: 2 073 MB/s on one connection;
    * H4: a transaction hop takes 0.21 ms.
  * **Rejected:**
    * H3: propagation exceeds single-node execution by 27.8 ms with 4 nodes and 34.6 ms with
      8 nodes (limits 10 and 15);
    * H5: syncing 200 blocks costs 1.44× execution (limit 1.25).
  * Post-hoc diagnostics put the excess in the durable append (5.6 ms per block) and in
    co-located nodes sharing the CPU. Network work is 1–2.5 ms per block.
* `qorion run` and `qorion submit`: a networked devnet node and the way to hand it
  transactions. Fuzz target `p2p_frames`. Threat model extended to M3.

### Proposed (M3, approved; see ADR-0013)
* **Peer-to-peer transport comparison** (`docs/research/network-transport.md`): libp2p vs
  QUIC (quinn + rustls) vs TCP + rustls, from crate sources and dependency trees. libp2p
  offers no post-quantum or hybrid peer identity and exposes no TLS exporter to bind one to.
  Recommended: TLS 1.3 over TCP with rustls, X25519MLKEM768 as the only key-exchange group,
  QORION hybrid authentication bound to the TLS exporter, no async runtime. That adds 5 crates
  to the workspace (libp2p would add 178). Feasibility prototype: 0.43 ms per handshake, and a
  classical-only client is refused. No dependency has been added yet.

### Fixed
* **Second Ed25519 provider disagreement, on key validity**: AWS-LC's provider checked only
  the length of an Ed25519 public key in `validate_public_key`, RustCrypto rejected non-points
  and small-order keys, so CreateAccount/RotateKey validity would have differed between nodes.
  Found while writing M2's registration rule; ADR-0011 amended, conformance test and the
  `ed25519_agreement` fuzz target extended (mutation check: the fuzzer finds it in seconds).

### Changed
* **State commitment version 2 (RFC-0004), breaking:** the state root is a compressed binary
  sparse Merkle tree keyed by account id, whose leaves commit to the key commitment instead
  of the key. O(k log n) per block (creation included), history-independent, with membership
  and non-membership proofs (`State::prove`, `verify_proof`, canonical `StateProof`
  encoding). Hash domains `state-leaf`, `state-node`, `state-empty` added, `state-entry`
  retired. `State::root` and `Overlay::root` are infallible. Chain directories created by
  earlier builds must be re-created from their genesis file. Known answers checked against an
  independent Python implementation; new `state_proof` fuzz target (3.3 M runs, no failure);
  four tree mutations tried, three detected, the fourth unreachable without deletions.
  The leaf cache below is superseded.
* Key authority (RFC-0003 §5): the key registered in state for the sender verifies its
  transactions; RFC-0002's `sender == AccountId(K)` check and `TxError::SenderMismatch` are
  removed, and `TransactionBody::sign` no longer requires the signer's key to match the sender.

### Added
* `qorion-state` leaf cache (node-side, root unchanged): a full ML-DSA-65 block at 100k
  accounts executes in 63 ms instead of 779 ms (EXP-005 follow-up); interior nodes remain O(n).
* EXP-006 (sparse Merkle state commitment): full ML-DSA-65 block at 1M accounts validates in
  20 ms single-threaded, of which 3.8 ms is the root (21 %); creation costs the same as
  change; H1, H2, H4, H5 accepted; H3 rejected on the first run because of a harness bias
  (clustered recipients), accepted after the correction (follow-up run).
* RFC-0004 and EXP-006 hypotheses (registered before implementation and measurement).
* EXP-005 (state commitment cost): hypotheses registered before the run; harness `exp005`
  (reproduce from `9ae4fe1`; it became the EXP-006 harness);
  results `results/EXP-005/2026-12-05/`. The O(n) state root dominates post-quantum block
  validation from about 2 100 accounts (98 % at 100k ML-DSA-65 accounts); a leaf cache would
  give 17×; H3 partly rejected (Ed25519 2.8× vs ≥ 3× predicted).
* RFC-0003: block format, account state, genesis, deterministic state transition, key rotation.
* `qorion-transaction`: `RotateKey` payload (tag `0x0003`).
* `qorion-block`: block header and block v1, canonical encoding, block id, transaction root.
* `qorion-state`: accounts, state root, copy-on-write overlay, canonical snapshot encoding.
* `qorion-runtime`: chain parameters and genesis, `execute_tx`, `execute_block`/`apply_block`
  (atomic), `build_block`; 12 scenario tests incl. cross-provider determinism, key rotation
  Ed25519 → ML-DSA-65 and a randomized replay test; five runtime mutations all detected.
* `qorion-crypto`: `validate_policy_public_key` (registration rule).
* `qorion-hashing`: domains `block-header`, `state-entry`, `genesis`.
* `qorion-storage`: append-only block log with checksummed records (header check so a
  damaged length is detected), atomic snapshots, tail repair; ADR-0012 (files, no database).
* `qorion-node`: single-node chain (init, open with recovery from the newest consistent
  snapshot + replay, produce, import, verify from genesis).
* `qorion-cli` (`qorion`): key files, genesis, transfer/create-account/rotate-key
  transactions, produce, head, account, verify (`--provider rust|aws-lc`), load.
* Crash tests: torn writes at every byte of the last record, mid-log damage, unusable and
  interrupted snapshots, invalid imports; repeated SIGKILL of a producing process (10 kills,
  600+ blocks, no loss or divergence). Power loss is not tested (needs fault injection).
* Protocol docs `block.md`, `state.md`; fuzz target `chain_objects` (block, genesis, state,
  account canonicality); 5 min runs of `chain_objects` (1.72 M) and `signed_transaction` with
  RotateKey seeds (2.21 M executions), no failure.

## M1 (done, unreleased)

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
