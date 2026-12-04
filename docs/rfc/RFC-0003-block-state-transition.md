# RFC-0003: Block format, account state and state transition (version 1)

Status: Draft, implemented in `qorion-block`, `qorion-state` and `qorion-runtime` (M2).
Normative summaries: `docs/protocol/block.md` and `docs/protocol/state.md`. Depends on RFC-0001
(signature policies) and RFC-0002 (transactions). Settles RFC-0002's open question on key
rotation (§5).

## 1. Goals and scope

1. A block format that commits to its transactions, to the resulting state and to its parent.
2. An account state with a commitment (state root) that any node can recompute.
3. A deterministic state transition: the same block on the same state gives the same post-state
   on every conforming node.
4. Key rotation without changing the account's identity, so that an account can move from
   Ed25519 to a post-quantum policy and keep its id.

Out of scope: consensus and block authentication (M4), networking (M3), fees (before any public
network), storage and crash recovery (rest of M2, separate design).

## 2. Block format

```text
BlockHeader = version:u16 (=1) | chain_id:u64 | height:u64 | parent:[32]
            | tx_count:u32 | tx_root:[32] | state_root:[32]                 (118 bytes)
Block       = BlockHeader | count:u32 | SignedTransaction*
block id    = H(block-header, BlockHeader encoding)
```

Choices:

* **`tx_count` in the header.** An RFC 9162 inclusion proof does not bind the tree size, which
  must come from an authenticated source (`docs/protocol/merkle.md`); the header is that
  source. It must equal the number of transactions.
* **`state_root` is the post-state** of this block: a light client can verify an account
  against a header without executing the block.
* **No timestamp.** Validity is by height (`valid_until`); nothing reads time. A consensus
  protocol may add one later (with the rule that bounds it), as a new header version.
* **No proposer and no signature.** On a single node they would sign nothing anyone checks.
  BFT consensus (M4) authenticates blocks with a certificate (a quorum of votes over the block
  id); that is a separate structure stored next to the block, not a header field, so that the
  header format does not depend on the consensus protocol.
* **Genesis parent.** The genesis block's `parent` is `H(genesis, Genesis encoding)`, so the
  genesis id commits to the chain parameters and initial accounts.
* **Block size.** Bounded by `max_block_bytes` (encoded block, header included), a genesis
  parameter. EXP-003 showed that space, not CPU, limits post-quantum blocks: 1 MiB holds 305
  ML-DSA-65 transfers, which validate in 4.8 ms on 12 threads. The devnet uses 1 MiB; choosing
  a public value needs a network model (bandwidth, propagation), which M3 provides.
* **No failed transactions in blocks.** A block is valid only if all its transactions execute.
  With no fees there is nothing to charge for a failed transaction, and including it would only
  waste space. Producers skip invalid candidates (`build_block`).

## 3. Account state

```text
Account     = key: bytes(≤ 4096) PolicyPublicKey | nonce:u64 | balance:u128
entry(id,a) = H(state-entry, id || Account encoding)
state root  = MTH([H(merkle-leaf, entry(id,a)) for accounts in ascending id order])
```

The root commits to every account's id, key, nonce and balance, in an order every node agrees
on. The leaf preimage (32 bytes) is shorter than any signed transaction (at least 191 bytes),
so a state leaf cannot be confused with a transaction leaf.

Limitation: the root is recomputed from all accounts on every block, O(n). EXP-005 measured
it. It becomes the larger part of single-thread block execution from about 2 100 ML-DSA-65
accounts, and takes 98 % (0.78 s per full block) at 100k. A node-side leaf cache, which does
not change the root and is now implemented, cuts the block to 63 ms (the root to 42 ms). Large states need a commitment with stable positions
(O(k log n), modelled at about 5 ms per block at 1M accounts). An incremental
authenticated structure (a sparse Merkle tree, or a Jellyfish-style tree) is a later decision
and must be measured first (EXP to be registered). Non-membership proofs are possible in
principle (adjacent leaves in the sorted list), but none are defined yet.

Accounts are never deleted.

## 4. Genesis

```text
ChainParams    = chain_id:u64 | allow_experimental:bool | max_block_bytes:u32
GenesisAccount = key: bytes(≤ 4096) PolicyPublicKey | balance:u128
Genesis        = ChainParams | count:u32 | GenesisAccount*
```

Rules: `max_block_bytes` lies between the size of an empty block (122 bytes) and 64 MiB;
every key passes registration validation (§6); experimental policies only if allowed; no two
accounts with the same id; the total supply fits in `u128`. Because the supply is fixed at
genesis and transfers conserve it, no later balance can overflow (the check exists anyway).

## 5. Key rotation

### Decision

`RotateKey { new_key }` (payload tag `0x0003`), signed by the account's current key,
replaces the account's registered key, and with it possibly the policy. The account id does
not change. From the next transaction on, the account is verified with `new_key`.

So the account id is the commitment to the key the account was *created* with. It is a name,
not a key. **State is the only authority on which key controls an account.** RFC-0002's check
`sender == AccountId(K)` is removed: the verifier looks `K` up in state by `sender`. A transaction
signed by any other key fails verification, because each component signature is bound to
the commitment of the key that made it (RFC-0001 `M_i`).

### Alternatives considered

| option | migration to PQ | drawback |
|---|---|---|
| (a) no rotation; move funds to a new account | new identity | ids that others store (recipients, future contracts or validators) break; two transactions |
| **(b) rotation, stable id (chosen)** | same identity | id no longer derivable from the key; state is needed to verify |
| (c) pre-rotation: each key commits to the hash of the next key (KERI-style) | same identity, and safe even if the current key is broken | the next key must be generated and stored in advance; more state; harder to use |

(b) is the smallest mechanism that meets the goal. (c) is the only one that still lets an
account migrate after its current algorithm is broken (§5.2). It can be added later as a policy
option on top of (b), so it remains a research item.

### Security analysis

| concern | outcome | test |
|---|---|---|
| old key after rotation | rejected from the next transaction on, including transactions pre-signed for later nonces | `key_rotation_ed25519_to_ml_dsa_keeps_the_account` |
| re-creating the rotated account from its original key | impossible: its id exists (`AccountExists`) | `the_original_key_cannot_recreate_a_rotated_account` |
| replaying a rotation | nonce | as for every transaction |
| rotating to an invalid key (e.g. small-order Ed25519) | rejected (§6, registration rule) | rotation test |
| rotating to a weaker policy (ML-DSA to Ed25519) | allowed: the owner's choice, like moving funds to a weaker account | — |
| rotating to someone else's public key | allowed without proof of possession; hands control to the key's holder, which harms only the rotating account | — |
| one key controlling several accounts | possible (a rotated-to key may also have its own account); harmless | — |

**Quantum break of the current key.** If Ed25519 can be forged, an attacker can sign a
`RotateKey` for any Ed25519 account and take it over. Rotation protects only accounts that
rotate *before* forgery becomes possible. That is the migration window every pre-quantum system
faces. This design cannot close it. Pre-rotation (c) or a recovery path with a different
trust anchor could. Operationally, a chain can disallow new Ed25519 registrations long before
a cryptographically relevant quantum computer appears. A height after which Ed25519 is refused
entirely is a governance question; it would also lock out accounts that never rotated.

## 6. State transition

`execute_block(state, parent, block)`:

1. `chain_id` is the chain's; `height = parent.height + 1`; `parent = id(parent header)`;
2. encoded size ≤ `max_block_bytes`; `tx_count = |txs|`; `tx_root = MTH(leaves(txs))`;
3. execute the transactions in order on a copy-on-write overlay; any failure invalidates the
   block;
4. `state_root` = root of the post-state;
5. only then are the changes applied. An invalid block changes nothing.

`execute_tx(tx)` at height `h`, where `S` is the sender's account:
1. `S` exists;
2. `verify_signed(tx, S.key)` (RFC-0002 stateless rules and signatures);
3. `nonce = S.nonce`, `h ≤ valid_until`;
4. payload:
   * **Transfer**: the recipient exists (accounts are created only by CreateAccount, which
     registers a key; a transfer to an unregistered id would strand the funds);
     `S.balance ≥ amount`; the recipient's balance does not overflow;
   * **CreateAccount**: the key passes registration validation; `AccountId(key)` does not
     exist; the new account has nonce 0 and balance 0;
   * **RotateKey**: `new_key` passes registration validation; `S.key = new_key`;
5. `S.nonce += 1` (`NonceExhausted` at `u64::MAX`).

All checks precede all writes, so each transaction is atomic.

**Registration validation** (`validate_policy_public_key`): the components match the policy,
and every component key is accepted by the provider's `validate_public_key`. For Ed25519 this
means the ADR-0011 rule: the key decodes to a curve point that is not of small order. While
this rule was being written, a provider disagreement turned up. AWS-LC checked only the
length of an Ed25519 key, so a node using it would have accepted CreateAccount blocks that a
RustCrypto node rejects. It is fixed and covered (ADR-0011 amendment).

**Determinism requirements.** No clock, randomness, floating point or iteration over unordered
collections (`BTreeMap` throughout); checked integer arithmetic; a provider that passes the
conformance suite. A node's provider must support every policy the chain allows. AWS-LC has
no SLH-DSA, so a node built on AWS-LC alone cannot validate a chain that allows SLH-DSA. It
must not pretend to (it rejects with `UnsupportedAlgorithm`, which would fork it off).
Choosing the consensus provider per chain is a deployment rule for M3.

## 7. Overhead (from EXP-003 and the tests)

Header: 118 bytes; empty block: 122 bytes. A block of n transactions costs 122 + Σ|tx| bytes.
Validation cost per transaction is the EXP-003 pipeline plus one account lookup and write in
an ordered map. The state root is O(accounts) per block (§3); its cost is not yet measured.

## 8. Open questions

* An incremental state commitment, and when it is needed (measure the O(n) root first).
* Fees or resource pricing; spam (still relying on permissioning).
* Maximum `valid_until - height` window; mempool rules.
* Account creation without a sponsor; proof of possession under a fee model.
* Pre-rotation or recovery for accounts whose algorithm is broken (§5.2).
* Header version 2 with consensus fields (M4).
* ~~Storage format, crash recovery and the single-node binary~~: done, not consensus
  (`docs/development/storage.md`, ADR-0012).
