# Testing methodology

| level | what | where |
|---|---|---|
| unit | identifiers, encodings (round trip, truncation, trailing bytes, wrong tag/version/algorithm/length), policy construction, domain separation, statistics | `#[cfg(test)]` modules |
| conformance | the same behavioural and negative suite for every provider: key sizes, sign/verify, tampered payloads and signatures, all-zero/all-one signatures, wrong keys, wrong algorithm ids, kind checks, policy downgrade, raw-signature forgery, partial hybrid, stripping, KEM implicit rejection | `qorion_crypto::conformance` (feature `conformance`), called from `crates/*/tests/conformance.rs` |
| differential | AWS-LC vs RustCrypto: identical public keys from identical seeds, cross-verification 0 B–16 KiB, agreeing rejections, Ed25519 non-canonical `S`, hedged ML-DSA, ML-KEM interop both ways | `crates/qorion-crypto-provider-aws-lc/tests/differential.rs` |
| harness | smoke-profile run of the EXP-001 worker for both providers | `experiments/EXP-001-signature-benchmark/src/main.rs` tests |
| canonicality (M1) | for codec, `TransactionBody`, `SignedTransaction`: random inputs and 1–3 stacked mutations (bit flips, byte edits, insertions, deletions, truncation, length-field overwrites) of valid encodings; property: decoding never panics and every accepted input re-encodes to itself. Fixed-seed SplitMix64, reproducible; not coverage-guided | `qorion-codec` feature `fuzzing`, `crates/qorion-transaction/tests/transaction.rs` |
| non-malleability (M1) | no mutated signed transaction that still decodes verifies | `qorion-transaction` tests |
| protocol (M1) | byte layouts against the spec, known-answer hashes and Merkle roots (computed independently with Python `hashlib`), Merkle proofs for every leaf of trees with 1–40 leaves and tampering, replay/downgrade/transplant attacks | `qorion-hashing`, `qorion-merkle`, `qorion-transaction` |
| third-party vectors (M1) | ed25519-speccheck (12) and Wycheproof EdDSA (210) through both providers: identical decisions required, Wycheproof valid/invalid results required | `crates/qorion-crypto-provider-aws-lc/tests/ed25519_vectors.rs` |
| third-party PQC vectors (M1) | Wycheproof ML-DSA-65 verify (203 run) and seed keygen/signatures (81) through both providers; Wycheproof ML-KEM-768 keygen from seed (100), decapsulation (201), encapsulation-key checks (265); NIST ACVP SLH-DSA-SHA2-192s/192f keyGen (20) and sigVer (28). Provenance: `test-vectors/README.md` | `crates/qorion-crypto-provider-aws-lc/tests/pqc_vectors.rs`, `crates/qorion-crypto-provider-rust/tests/slh_dsa_acvp.rs` |
| state transition (M2) | genesis rules, execution rules, header tampering, atomicity of invalid blocks, replay across blocks, key rotation Ed25519 → ML-DSA-65, blocks built with RustCrypto validated with AWS-LC, randomized 20-block run (supply conservation, nonces, replay from genesis). Mutation check: five deliberate runtime bugs, each detected | `crates/qorion-runtime/tests/runtime.rs` |
| storage and crash recovery (M2) | record framing (every prefix, every bit flip); torn tail at every byte; mid-log damage; unusable/interrupted snapshots; invalid import; repeated SIGKILL of a producing `qorion` process. Details and limits: `docs/development/storage.md` | `crates/qorion-storage`, `crates/qorion-node/tests/recovery.rs`, `crates/qorion-cli/tests/cli.rs` |
| devnet network (M3) | Hello checks one by one (relayed into another session, reflected, relabelled role, other chain, version, unknown key, swapped key, tampered signature, wrong dial direction); seals bound to block, chain and authority; frame heads rejected before the payload (unknown type, empty, one byte over each maximum), byte-by-byte delivery, exact payload decoding; network-file parsing; in-process devnets over loopback TLS (4 nodes propagating transactions and sealed blocks; a restarted follower syncing 40 blocks in batches of 16; strangers, other chains and wrong dial directions refused; a configured follower's forged seal rejected; a classical-only TLS client refused); a 3-process devnet through the `qorion` binary. Mutation check: removing the seal check, the role check, the exporter in the signed message, the dialled-peer check, the dial-direction check or the chain check each fails a test; removing the key-equality check does not (equivalent: lookup is by the key's commitment) | `crates/qorion-network`, `crates/qorion-cli/tests/cli.rs` |
| coverage-guided fuzzing (M1) | `cargo +nightly fuzz` targets: `signed_transaction`, `transaction_body`, `crypto_objects` (canonicality: accepted input re-encodes identically), `chain_objects` (block, genesis, state, account canonicality, M2), `merkle_verify` (no panic, no proof for a non-member, genuine proofs verify), `ed25519_agreement` (both providers decide alike on key validity and verification), `state_proof` (M2: no false claim verifies), `p2p_frames` (M3: no panic, canonical frames, result independent of read sizes; 0.68 M runs in 90 s with no failure; a deliberate buffer-compaction bug is found within a minute). Seeds from `make_seeds`. First local run 2026-12-04: 10 min per target, 56.7 M executions in total, no failure. CI: 60 s per target | `fuzz/` |
| mutation (manual, M0) | disabling security checks must fail tests; results in ADR-0006 | — |

Rules: library code must not panic on input (clippy denies `unwrap`, `expect`, `panic`,
indexing and unchecked arithmetic outside tests); a test is reported as passed only if it ran.

CI runs `infrastructure/scripts/check.sh`-equivalent steps on every push.

Run the fuzzers locally (nightly + cargo-fuzz, `docs/development/setup.md`):

```sh
cd fuzz && cargo +nightly run --release --bin make_seeds
cargo +nightly fuzz run signed_transaction corpus/signed_transaction -- -max_total_time=600
```

Vectors with a non-empty FIPS 204/205 context string, or for the internal interface, cannot be
expressed through QORION's interface (empty context, ADR-0007) and are skipped there; for
SLH-DSA they are run against the implementation directly. Not covered: ML-DSA/SLH-DSA
pre-hash modes (unused), ML-KEM encapsulation with injected randomness (the provider API
does not take it; the encapsulation-key input check is covered), and ML-KEM on AWS-LC (no KEM
in that provider).
