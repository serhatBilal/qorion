# Threat model (M0)

Scope: the cryptography SDK (`qorion-crypto`, providers) and the EXP-001 harness. No node,
network, consensus or storage exists yet; their threat models are added with those milestones.

## Assets
* Account secret keys (seeds) and prepared/expanded signing keys in memory.
* Integrity of signature verification: only the holder of all component keys of an account's
  policy can produce an accepted envelope.
* Integrity of benchmark results (no fabricated or unreproducible numbers).

## Adversaries
1. **Network adversary**: supplies arbitrary bytes as keys, signatures, envelopes, messages.
2. **Classical cryptanalyst**: may break Ed25519 in the future (or now, given a flaw).
3. **Quantum adversary (future)**: can run Shor's algorithm against Ed25519; Grover gives a
   quadratic speed-up against hash/symmetric primitives. Harvest-now-forge-later applies to
   long-lived public keys.
4. **Implementation-flaw adversary**: exploits a bug in one implementation (e.g. a verification
   difference between two providers, a non-constant-time operation).
5. **Local observer**: reads logs, crash dumps, swap.

## Security assumptions (explicit)
* FIPS 203/204/205 algorithms are secure at their claimed categories; the implementations used
  are correct. **Neither assumption is verified by QORION.** The RustCrypto PQC crates state
  they have never been independently audited; QORION's code has not been reviewed either.
* The operating system RNG (`getrandom`, AWS-LC's RNG) produces uniform bytes.
* SHA3-256 is collision resistant (key commitments).
* Hybrid policy: unforgeable while at least one component is unbroken **and** both
  implementations are correct (RFC-0001).

## Controls (M0–M1)
| threat | control | where |
|---|---|---|
| malformed / oversized inputs | fixed-size containers, strict canonical decoding, no panics on input (clippy denies `unwrap`/indexing in library code) | `qorion-crypto` |
| algorithm confusion (KEM as signature, relabelled ids) | typed `AlgorithmKind`, tags, per-object algorithm checks | `algorithm`, `keys`, providers |
| downgrade / stripping / cross-key replay | strict AND policy, key commitment, domain separation | `policy`, RFC-0001 |
| Ed25519 malleability | `verify_strict` (RustCrypto); non-canonical `S` rejected by both providers (test) | providers |
| secret leakage via logs | `SecretKey`/`SharedSecret` not `Clone`, `Debug` redacted; errors carry no data | `keys`, `error` |
| secret remnants in memory | `Zeroizing` buffers; upstream `zeroize` features enabled for expanded keys | crypto crates |
| implementation bugs | conformance suite on every provider; differential tests (same-seed keys, cross-verification, agreeing rejections, KEM interop) | tests |
| transaction replay, cross-chain replay, downgrade, signature transplant | nonce, chain id, validity window, policy and sender in signed body, account id = key commitment | `qorion-transaction`, RFC-0002 |
| non-canonical encodings, length-field exhaustion | canonical codec, bounds before allocation, canonicality tests | `qorion-codec`, ADR-0010 |
| vulnerable dependencies | `cargo audit`, `cargo deny` | `infrastructure/scripts/check.sh` |

## Known gaps (open)
* **Side channels**: no constant-time verification of our code or of the providers. Upstream
  `ml-dsa` 0.1.2 lists recent constant-time fixes, which shows this is an active risk area.
* **Ed25519 verification semantics**: implementations differ on edge cases (small-order points,
  non-canonical `R`/`A`, cofactored vs cofactorless equation; Chalkias et al., *Taming the many
  EdDSAs*, 2020). Only non-canonical `S` and random tampering are tested so far. Consensus needs
  one exact rule set, tested against all providers (follow-up of EXP-002).
* **OS RNG failure**: two upstream APIs take infallible RNGs (SLH-DSA keygen, ML-KEM encaps);
  an RNG failure panics there instead of returning an error.
* **Known-answer tests**: ACVP / Wycheproof vectors are not yet run (planned, see
  `docs/development/testing.md`); differential testing is the current substitute.
* **Fuzzing**: transaction and codec decoders are checked with deterministic random and
  mutation testing of the canonicality property (M1); coverage-guided fuzzing (`cargo-fuzz`,
  nightly) is not yet set up.
* **Key storage**: secret keys have a canonical encoding but no encrypted storage format.
* **Memory**: zeroization does not cover copies made by the OS (swap, core dumps) or by the
  compiler (moves); no `mlock`.
* **Replay**: addressed by the transaction layer (RFC-0002: nonce, chain id, validity
  window); enforcement of the nonce advance is in the state transition (M2).
* **Spam**: no fees exist (no economics), so nothing prices transactions; a permissioned
  devnet is assumed until a fee design exists (RFC-0002 §7).

## Non-goals in M0
Network, consensus, storage, wallets, any production key handling.
