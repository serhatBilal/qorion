# Threat model (M0–M3)

Scope: the cryptography SDK (`qorion-crypto`, providers), the protocol crates (M1), the
single-node chain and its storage (M2), and the permissioned devnet network (M3,
`qorion-network`, RFC-0005). There is no consensus yet (M4).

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
6. **Network attacker on the devnet** (M3): reads, drops, injects and relays TCP traffic
   between nodes, and connects to any node. A future quantum attacker of this kind can forge
   Ed25519 signatures in real time.
7. **Malicious admitted peer** (M3): holds a configured follower key and runs modified code.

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
| consensus split on Ed25519 edge cases | single validity rule (ADR-0011), enforced in every provider, conformance test | providers, EXP-002 |
| Ed25519 malleability | `verify_strict` (RustCrypto); non-canonical `S` rejected by both providers (test) | providers |
| secret leakage via logs | `SecretKey`/`SharedSecret` not `Clone`, `Debug` redacted; errors carry no data | `keys`, `error` |
| secret remnants in memory | `Zeroizing` buffers; upstream `zeroize` features enabled for expanded keys | crypto crates |
| implementation bugs | conformance suite on every provider; differential tests (same-seed keys, cross-verification, agreeing rejections, KEM interop) | tests |
| transaction replay, cross-chain replay, downgrade, signature transplant | nonce, chain id, validity window, policy and sender in signed body, account id = key commitment | `qorion-transaction`, RFC-0002 |
| unauthorised key change, use of a rotated-out key | RotateKey signed by the current key; state is the only key authority; nonce | `qorion-runtime`, RFC-0003 §5 |
| invalid block partially applied, state divergence | atomic block execution (overlay), deterministic transition, state root in the header, cross-provider test | `qorion-runtime`, `qorion-state` |
| consensus split on key registration | one registration rule (`validate_policy_public_key`, ADR-0011 amendment), conformance test, differential fuzzing | providers |
| non-canonical encodings, length-field exhaustion | canonical codec, bounds before allocation, canonicality tests | `qorion-codec`, ADR-0010 |
| vulnerable dependencies | `cargo audit`, `cargo deny` | `infrastructure/scripts/check.sh` |
| outsiders connecting, impersonating a peer, relaying or reflecting authentication (M3) | Hello: hybrid signature over the TLS exporter, chain and role, checked against the network file before any other message; dial-direction rule | `qorion-network` `auth`, `conn`; RFC-0005 §3 |
| harvest-now-decrypt-later, classical downgrade of the session key (M3) | TLS 1.3, X25519MLKEM768 as the only group (a classical-only client is refused, test) | `qorion-network` `tls`, ADR-0013 |
| a follower injecting blocks (M3) | authority seal over chain and block id, verified before execution; full block validation; a bad seal or an invalid sealed block disconnects the sender | `qorion-network` `service`, RFC-0005 §5 |
| oversized or malformed messages (M3) | per-type frame maximums checked from the head before buffering; canonical decoding; outbound queue bound (a non-reading peer is dropped); 5 s Hello deadline; 16 pending handshakes; 30 s idle timeout | `qorion-network` `message`, `conn`, `service`; fuzz target `p2p_frames` |
| an admitted peer flooding (M3) | per-peer token buckets by message type and a 4 MiB inbound credit, both by backpressure; 64 MiB outbound cap; GetBlocks served one batch at a time; stale blocks checked from memory only. Measured before and after (EXP-008) | `qorion-network` `limits`, `conn`, `service`; RFC-0005 §7 |
| mempool stuffing by one account (M3) | one transaction per (sender, nonce), so at most 16 places per account | `qorion-network` `mempool`; RFC-0005 §6; EXP-008 S4 |

## Known gaps (open)
* **Migration window**: an account whose current algorithm is broken can be taken over by a
  forged `RotateKey`; rotation protects only accounts that rotate before forgery is feasible.
  Pre-rotation (KERI-style) or recovery is open research (RFC-0003 §5).
* **State commitment scaling** (EXP-005): the O(n) state root dominates block validation
  from about 2 000 ML-DSA-65 accounts (98 % at 100k). An attacker who can create accounts
  cheaply (no fees yet) can slow every node linearly. **Addressed by RFC-0004**: a sparse
  Merkle tree keyed by id costs O(k log n) per block, creation included (EXP-006: 3.8 ms per
  full ML-DSA-65 block at 1M accounts; creating an account costs the same as changing one).
  Remaining: grinding ids with long shared prefixes lengthens paths by one node hash per bit
  of work doubled (RFC-0004 §4).
* **Provider coverage per chain**: a node's provider must support every policy the chain
  allows (AWS-LC has no SLH-DSA); not yet enforced at start-up (no node yet).
* **Side channels**: no constant-time verification of our code or of the providers. Upstream
  `ml-dsa` 0.1.2 lists recent constant-time fixes, which shows this is an active risk area.
* **Ed25519 verification semantics**: one rule fixed by ADR-0011 after EXP-002 found the two
  providers disagreeing on small-order keys/nonces (a consensus split). Both now agree on the
  speccheck and Wycheproof vectors; non-canonical encodings are covered only by four vectors.
* **PQC vector coverage**: Wycheproof ML-DSA-65 / ML-KEM-768 and ACVP SLH-DSA vectors pass
  (both providers agree on all ML-DSA vectors run). Not covered: vectors needing a non-empty
  context through our interface (unused by design), ML-KEM on a second provider (no
  differential check for the KEM), encapsulation with fixed randomness.
* **OS RNG failure**: two upstream APIs take infallible RNGs (SLH-DSA keygen, ML-KEM encaps);
  an RNG failure panics there instead of returning an error.
* **Fuzzing depth**: coverage-guided fuzzing exists (`fuzz/`, 10 min per target so far, no
  findings); short runs say little about rare paths, so longer campaigns (hours, OSS-Fuzz-like)
  are needed before any public network.
* **Key storage**: secret keys have a canonical encoding but no encrypted storage format; the
  `qorion` tool writes them unencrypted with mode 0600 (devnet only).
* **Storage integrity is not authentication**: record checks detect accidental damage only;
  whoever can write the node's directory can rewrite its history (blocks are re-validated on
  replay, so a rewrite must still be a valid chain from genesis). No lock prevents two writers.
* **Power loss**: crash safety is tested for process kills and constructed torn writes, not
  for real power loss (no fault injection below the file system yet).
* **Memory**: zeroization does not cover copies made by the OS (swap, core dumps) or by the
  compiler (moves); no `mlock`.
* **Replay**: addressed by the transaction layer (RFC-0002: nonce, chain id, validity
  window); enforcement of the nonce advance is in the state transition (M2).
* **Devnet authentication protocol is our own (M3)**: the Hello (RFC-0005 §3) follows the TLS
  exporter channel-binding pattern but has had no review outside this project. Its security
  argument is a sketch, and the custom TLS verifier accepts any TLS-level key by design.
* **No consensus (M3)**: one authority seals blocks. If it stops, the chain stops. If it
  equivocates, followers log the conflict but can split. A malicious admitted peer can
  withhold blocks and transactions. Its flooding is bounded per peer (RFC-0005 §7, EXP-008),
  but it is not punished: there is no peer scoring, and k malicious peers cost k times as
  much.
* **Handshake slots (M3)**: an unauthenticated host can hold the 16 pending-handshake slots
  for 5 s at a time and delay honest connections (RFC-0005 §9). Not measured.
* **Mempool by many accounts**: 512 funded accounts can still fill the 8 192 places.
* **Network file is trusted**: whoever can edit a node's network file decides which keys it
  admits and which key it accepts seals from.
* **Spam**: no fees exist (no economics), so nothing prices transactions; a permissioned
  devnet is assumed until a fee design exists (RFC-0002 §7).

## Non-goals so far
Consensus (M4), public networks, wallets, any production key handling.
