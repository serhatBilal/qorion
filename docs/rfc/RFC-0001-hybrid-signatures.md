# RFC-0001: Signature policies and the experimental Ed25519 + ML-DSA-65 hybrid

Status: Draft, implemented in `qorion_crypto::policy` (M0). Experimental: no production claim.

## 1. Goals

1. An account states which algorithms must sign its transactions (its *signature policy*).
2. A hybrid policy remains unforgeable while **either** Ed25519 or ML-DSA-65 is unbroken
   (assuming correct implementations), so a classical break or an ML-DSA break alone does not
   allow forgeries.
3. No downgrade: a signature valid under one policy is never accepted under another.
4. Algorithm agility: policies are versioned identifiers; new ones can be added without
   reinterpreting old data.

## 2. Construction

* Policy `0x0101` = (Ed25519, ML-DSA-65); verification succeeds iff **both** verify.
* Account key commitment: `C = SHA3-256("QORION/key-commitment/v1\0" || enc(PolicyPublicKey))`,
  where the encoding includes the policy identifier, each component's algorithm identifier and
  public key. An account identity (address format: M1) is derived from `C`.
* Component `i` signs
  `M_i = "QORION/sig/v1\0" || policy || C || count || i || alg_i || len(msg) || msg`.
* Verification inputs: the account's **registered** policy and public keys (from state), the
  message, the envelope. Checks, in order: key policy = registered policy; envelope policy =
  registered policy; component count and algorithms match; every component verifies.

## 3. Properties and the attacks they address

| attack | prevented by |
|---|---|
| strip ML-DSA half, present Ed25519 half as an Ed25519-policy signature | `M_i` contains policy and `C`; the single-key `C'` differs |
| replay a component under a different composite key | `M_i` contains `C` |
| swap / reorder components | index and algorithm in `M_i`; envelope decoding checks order |
| claim a weaker policy in the envelope | verifier uses the registered policy |
| relabel a signature with another algorithm identifier | algorithm checks; providers reject mismatches |
| signature over the raw message reused (another protocol, same key) | domain tag |
| transaction replay (same chain / other chain) | **not handled here**: `msg` must contain protocol version, chain ID, sender's key commitment, nonce, validity window and canonical payload (transaction layer, M1) |

Tested in `qorion_crypto::conformance::{policy, hybrid}` for both providers. Mutation testing in
M0 found that two checks are currently redundant (envelope policy check; policy id in `M_i`) and
retained as defence in depth (ADR-0006).

## 4. Transaction context requirement (for M1)

The transaction layer must serialise into `msg`, canonically: protocol version, chain ID,
account key commitment `C`, nonce, validity information (e.g. expiry height), signature policy
identifier, and the canonical payload. RFC-0002 (M1) will define it.

## 5. Open questions

* Whether separate per-component messages (current) or a single message signed by both is
  preferable, compared with IETF composite signature drafts (draft-ietf-lamps-pq-composite-sigs).
* Strong unforgeability of the combination (ML-DSA is designed to be strongly unforgeable; Ed25519 strict verification is
  required for non-malleability; implementations must agree, see the threat model).
* Key rotation and policy migration (e.g. Ed25519 → hybrid → ML-DSA only).
* Signature size: the envelope is 3394 bytes; EXP-001 quantifies the cost.
