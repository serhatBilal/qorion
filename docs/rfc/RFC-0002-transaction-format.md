# RFC-0002: Transaction format version 1

Status: Draft, implemented in `qorion-transaction` (M1). Normative summary:
`docs/protocol/transaction.md`. Depends on RFC-0001 (signature policies).

## 1. Goals

1. An account-based transaction format with the fields required by the project specification:
   version, chain id, sender, nonce, recipient, amount, payload, signature policy, signature
   envelope; initial types Transfer and CreateAccount (validator transactions in M4).
2. The signed context contains protocol version, chain id, the sender's key commitment, nonce,
   validity information, signature policy identifier and the canonical payload (RFC-0001 §4).
3. Replay protection on the same chain and across chains; no downgrade; non-malleable ids.
4. One canonical binary encoding (ADR-0010); integers only.

## 2. Accounts

`AccountId = key commitment = SHA3-256("QORION/key-commitment/v1\0" || PolicyPublicKey
encoding)`. The encoding contains the policy id and every component's algorithm id and public
key, so the id commits to the complete key set *and* the policy.

Consequences: (a) the same Ed25519 key under policy Ed25519 and under the hybrid gives two
different accounts, which is what makes the downgrade below fail; (b) changing keys or policy
changes the account. Key rotation and policy migration (e.g. Ed25519 → hybrid) need an
explicit mechanism in M2 (e.g. a rotation transaction mapping an id to a new key), so that
migrating to post-quantum keys does not require moving to a new identity; the choice is open.

*Update (RFC-0003 §5):* chosen: `RotateKey` with a stable id. The account id is the commitment
to the key the account was created with; the key registered in state is the only authority, and
the check `sender == AccountId(K)` below no longer applies.

The verifier obtains the sender's `PolicyPublicKey` from state (registered by CreateAccount or
genesis), not from the transaction. Steady-state transactions therefore carry only the
envelope; the public key (up to 2 005 bytes) is paid once, in CreateAccount.

CreateAccount is sent by an existing account and registers someone else's key. No proof of
possession is required: registering a key one does not control creates an account nobody but
the key holder can use, and its id is determined by the key, so no one else's account can be
claimed. Whether account creation should be possible without a sponsor is an M2 question.

## 3. Format

See `docs/protocol/transaction.md`. Choices:

* `version:u16` first, checked by the decoder; a new format is a new version, never a
  reinterpretation.
* `chain_id:u64` rather than a genesis hash: known before genesis, small. Chains must not
  share ids (registry with the genesis configuration, M2).
* `sender` is explicit even though it is derivable from the key: the body is then
  self-describing and the stateless check `sender == AccountId(K)` binds the transaction to the
  key the verifier looked up.
* `policy` explicit for the same reason (algorithm identifiers in the signed data, spec §6).
* `valid_until` (inclusive height) as the validity information: bounds how long a pending
  transaction can be included; a lower bound (`valid_from`) has no use yet.
* No fee field: there are no economics at this stage. Without fees nothing limits spam; a
  devnet relies on permissioning (M3). A fee or resource-pricing design must precede any
  public network.
* Amount `u128`: no floating point; checked arithmetic.
* Payload tags `u16`; validator range reserved.

## 4. Signing and identifiers

`signing message = "QORION/tx-signing/v1\0" || body`, passed to `PolicySigner::sign`, which
produces one signature per component over `M_i` (RFC-0001), binding each to the policy, the
key commitment and its index. The domain prefix keeps transaction signatures disjoint from any
future signed object (blocks, votes), which will have their own domains.

`tx id = H(tx-id, body)`: excludes the signature. ML-DSA and SLH-DSA signing is hedged, so one
body has many valid envelopes; all of them have the same id, and the nonce rule admits at most
one. The Merkle leaf commits to the full signed encoding, so a block commits to the exact
signatures it contains.

## 5. Security analysis

| attack | defence | test |
|---|---|---|
| replay on the same chain | `nonce` must equal the sender's next nonce; inclusion advances it | `replay_on_the_same_chain_is_stopped_by_the_nonce` |
| replay on another chain | `chain_id` in the signed body; checked against the node's id | `replay_on_another_chain_fails` |
| delayed inclusion of an old pending transaction | `valid_until` | same test |
| field modification | every body byte is in the signed message | `every_body_field_is_signed` |
| moving a signature to another transaction | signature over the full body | `signatures_do_not_move_between_transactions_or_accounts` |
| using another account's key / re-signing someone's body | `K` from state by `sender` (RFC-0003); each signature bound to `K`'s commitment | same test |
| downgrade (hybrid account, Ed25519-only forgery) | policy in body = registered policy; account id commits to the policy | `policy_downgrade_fails` |
| component stripping | envelope component count fixed by policy (RFC-0001) | same test |
| type confusion (transfer read as account creation) | explicit payload tag in the signed body | encoding tests |
| non-canonical encodings / malleated bytes | canonical decoding; Ed25519 strict verification | `canonical_under_random_and_mutated_inputs`, `no_mutation_of_a_signed_transaction_verifies` |
| resource exhaustion by length fields | every length bounded before allocation | codec tests |

Not addressed: spam/fees (no economics), transaction ordering and front-running, privacy
(everything is public), account existence and balance checks (M2 state), key compromise.
A sender who signs two different transactions with the same nonce makes both valid
candidates; only one can be included (expected account-model behaviour).

## 6. Overhead

Signed Transfer: 191 bytes (Ed25519), 3 436 (ML-DSA-65), 3 508 (hybrid), 16 351 / 35 791
(SLH-DSA-192s/f). The signature is 34 % of an Ed25519 transfer and 96 % of an ML-DSA-65
transfer. EXP-003 measures the effect on block sizes and validation throughput.

## 7. Open questions

* ~~Key rotation and policy migration without changing account identity (M2).~~ Settled by
  RFC-0003 §5 (RotateKey, stable id, state as key authority; `sender == AccountId(K)` removed).
* Fees / resource pricing before any public network.
* Maximum `valid_until - height` window (mempool bounds).
* Whether CreateAccount needs a sponsor or proof of possession under a fee model.
* Signature aggregation or batch verification to reduce the ML-DSA overhead (research).
