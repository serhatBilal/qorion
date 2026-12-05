# RFC-0004: State commitment version 2 (compressed sparse Merkle tree)

Status: Draft, implemented in `qorion-state` (M2), measured by EXP-006: a full ML-DSA-65 block at
1M accounts costs 3.8 ms of state root (21 % of single-thread validation), and creating
accounts costs the same as changing them. Replaces the state root of RFC-0003 §3 (the
sorted-list Merkle tree); the rest of RFC-0003 is unchanged. Normative summary:
`docs/protocol/state.md`. Motivated and budgeted by EXP-005, evaluated by EXP-006.

## 1. Problem

RFC-0003 committed to the state as an RFC 9162 tree over all accounts in ascending id order.
EXP-005 measured it:

* recomputed in full, it takes 98 % of single-thread block execution at 100k ML-DSA-65
  accounts (769 ms of 784 ms per full block);
* with a node-side leaf cache, 75 % remains (interior nodes, about 400 ns per account, O(n)).

A leaf's position in that tree is its rank, so creating one account moves every later leaf.
Incremental maintenance therefore fails on exactly the blocks an attacker can produce for
free: blocks that create accounts. And each changed account rehashes its full public key
(1 952 bytes for ML-DSA-65).

## 2. Requirements

1. **Cost per block O(k log n)** for k changed or created accounts among n.
2. **History independence.** The root depends only on the set of accounts, not on the order
   in which they were created or changed. Two nodes that reach the same accounts by
   different paths (snapshot and replay, or block-by-block) agree on the root without
   further rules.
3. **Membership and non-membership proofs**, for light clients and for later state sync
   ("this account does not exist" must be provable, for example before a CreateAccount).
4. **Hash-based only.** The commitment must not rest on any number-theoretic assumption a
   quantum computer breaks. Its security reduces to SHA3-256 collision and second-preimage
   resistance. No claim beyond that is made.
5. Deterministic and simple enough to specify in a page and implement without a new
   dependency.

## 3. Alternatives

| option | cost per block | history-independent | non-membership proof | hash-only | notes |
|---|---|:---:|:---:|:---:|---|
| (a) sorted-list tree (RFC-0003) | O(n) | yes | adjacent leaves | yes | the measured bottleneck |
| (b) append-only tree in creation order (RFC 9162) | O(k log n) | **no** | no (needs an id → index map, uncommitted) | yes | simplest incremental option |
| **(c) compressed binary sparse Merkle tree keyed by id (chosen)** | O(k log n), expected depth ≈ log2 n + 1.3 | yes | yes | yes | Diem/Aptos-style leaf shortcuts |
| (d) 16-ary Patricia/Jellyfish trie | O(k log16 n) node updates, each hashing 16 children | yes | yes | yes | saves disk reads, which an in-memory state does not need; proofs about 4× larger; more complex |
| (e) Verkle tree (vector commitments, e.g. KZG or IPA) | small proofs | yes | yes | **no** | rests on pairings or discrete log: broken by a quantum computer. Rejected by requirement 4 |

(b) fails requirements 2 and 3. (d) solves a problem (random disk access) that this node does
not have, at the price of proof size, which post-quantum signatures already make a scarce
resource. (c) meets every requirement.

## 4. Definition

```text
key(id)      = id                                  256 bits, bit 0 = most significant bit of byte 0
LeafData     = id:[32] | key_commitment:[32] | nonce:u64 | balance:u128        (88 bytes)
leaf         = H(state-leaf,  LeafData encoding)
node(l, r)   = H(state-node,  l || r)
EMPTY        = H(state-empty, "")
```

`key_commitment` is the commitment of the account's *current* key
(`SHA3-256("QORION/key-commitment/v1" 0x00 || PolicyPublicKey encoding)`, RFC-0001). For an
account that never rotated it equals the id.

The tree `T(S, d)` over a set S of leaves whose ids share their first d bits:

```text
T(∅, d)   = EMPTY
T({x}, d) = leaf(x)                                 a single leaf is lifted to the highest position
T(S, d)   = node(T(S0, d+1), T(S1, d+1))            |S| ≥ 2; S0, S1: ids with bit d = 0, = 1
state root = T(all accounts, 0)
```

Because ids are distinct, every set of two or more ids splits before depth 256. A subtree with
one leaf is always represented by that leaf, so there is exactly one tree, and one root, for
each set of accounts (requirement 2). `node(EMPTY, leaf)` never occurs in a valid tree.

**Choices.**

* **The leaf commits to the key commitment, not the key** (EXP-005 implication 4). Changing an
  account's nonce or balance rehashes 88 bytes instead of about 2 KB for ML-DSA-65, and the
  commitment is already computed once per key (`PolicyPublicKey` caches it). Anyone who needs
  the key itself (to verify a signature) obtains it from a full node and checks it against
  `key_commitment`. Collision resistance of SHA3-256 makes that binding as strong as the
  binding between an id and its key.
* **The leaf contains the id.** A lifted leaf hashes the same at any depth, and a proof
  cannot present one account's leaf as another's (§5).
* **Three new domains** (`state-leaf`, `state-node`, `state-empty`) instead of reusing the
  transaction tree's `merkle-*` domains, so that no state hash can be presented as a
  transaction-tree hash or the reverse. The `state-entry` domain of RFC-0003 is retired.
* **Binary, not 16-ary** (§3 (d)).

**Depth and grinding.** Ids are SHA3-256 outputs, so a tree of n random accounts has expected
leaf depth about log2 n + 1.3. An attacker who wants a deep path must generate keys whose
commitments share a long prefix with a target: about 2^b key generations for b shared bits.
Every extra bit doubles the work, and each costs the honest nodes only one more node hash per
update of that account. Depth is at most 256, reached only with a SHA3-256 near-collision.

## 5. Proofs

```text
StateProof = count:u32 (≤ 256) | sibling:[32]*count | tag:u8 | LeafData if tag = 1
```

`sibling[i]` is the hash of the sibling at depth i on the path from the root to the id's
position; `tag` = 0 means the path ends in EMPTY, 1 that it ends in the given leaf.

**Verification** of a claim about `id` against `root`:

1. let `d = count`, and let `t` = EMPTY if `tag = 0`, else `leaf(LeafData)`;
2. **membership** of account `a`: require `tag = 1`, `LeafData.id = id`, and
   `LeafData = (id, commitment(a.key), a.nonce, a.balance)`;
3. **non-membership**: require `tag = 0`, or `tag = 1` with `LeafData.id ≠ id` and
   `LeafData.id` equal to `id` in its first d bits;
4. fold from the bottom: for i = d−1 down to 0, `t = node(sibling[i], t)` if bit i of id is 1,
   else `node(t, sibling[i])`; accept iff `t = root`.

**Why the terminal leaf carries its full data and not just a hash.** If a proof gave a leaf's
id and its hash separately, a prover could take the leaf of `id` itself, label it with some
other id sharing the same prefix, and "prove" that `id` does not exist. With the full
LeafData the verifier recomputes the hash, so the label must be the real id (else SHA3-256
collision). The test suite includes this forgery.

**Soundness sketch.** A path that hashes to the root fixes, by collision resistance, the node
at each position along it. A terminal EMPTY at depth d means no account's id has the
d-bit prefix of `id`. A terminal leaf at depth d whose id shares those d bits is the only
account with that prefix, so `id` is present iff it is that leaf's id. A non-canonical path
(for example one that extends a lifted leaf with EMPTY siblings) hashes to a different value
and is rejected. Leaves, nodes and EMPTY live in separate domains, so none can stand for
another.

Proof size: 4 + 32·d + 1 (+ 88) bytes, d ≈ log2 n + 1.3, so about 750 bytes at one million
accounts. That is a fifth of one ML-DSA-65 signature.

## 6. Implementation

`qorion-state` keeps the accounts in a `BTreeMap` and the tree as immutable nodes shared
through `Arc` (path copying). An `Overlay` computes the post-state root by rebuilding only the
paths of its changed ids, one recursive pass over the sorted changes, so nodes shared by
several changed ids are hashed once. The base state is untouched, so an invalid block costs
nothing to discard. The overlay caches that new tree; `State::apply` adopts it only if the
state still has the root the tree was built from, and otherwise recomputes. Decoding a
snapshot rebuilds the tree from the accounts (O(n)). `State::root_uncached` rebuilds from
scratch, for tests and audits. The runtime tests compare it with every block's root.

No `unsafe`, no new dependency, no recursion deeper than 257 frames.

## 7. Compatibility

The state root changes meaning; block and header formats do not. There is no deployed chain.
Chains created by earlier builds (devnet directories) do not verify under this version and
must be re-created from their genesis file. Header version 1 is kept: no chain with the old
root exists to be told apart.

## 8. Open questions

* Proof transport and light-client protocol (M3).
* Disk-backed nodes when the state outgrows memory (EXP-005: about 2.5 KB per ML-DSA-65
  account in memory).
* Parallel tree update (the two subtrees of a node are independent).
