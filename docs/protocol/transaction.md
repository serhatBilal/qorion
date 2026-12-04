# Transaction format version 1

Status: M1, normative summary of RFC-0002. Implementation: `crates/qorion-transaction`.
Encoding rules: `docs/protocol/codec.md`.

## Types (`qorion-primitives`)

| type | encoding | meaning |
|---|---|---|
| `ChainId` | `u64` | network identifier |
| `AccountId` | `[u8; 32]` | key commitment of the account's `PolicyPublicKey` (RFC-0001) |
| `Nonce` | `u64` | per-account sequence number |
| `Height` | `u64` | block height |
| `Amount` | `u128` | integer amount; checked arithmetic |

## Encoding

```text
TransactionBody   = version:u16 (= 0x0001)
                  | chain_id:u64
                  | sender:AccountId
                  | policy:u16            SignaturePolicy (docs/protocol/algorithm-ids.md)
                  | nonce:u64
                  | valid_until:u64       last height at which the transaction may be included
                  | payload

payload           = 0x0001 Transfer       | recipient:AccountId | amount:u128
                  | 0x0002 CreateAccount  | public_key: bytes(≤ 4096) = PolicyPublicKey encoding
                  (0x0100..0x01ff reserved for validator transactions, M4; others undefined)

SignedTransaction = TransactionBody | envelope: bytes(≤ 40000) = SignatureEnvelope encoding
```

## Derived values

```text
signing message = "QORION/tx-signing/v1" || 0x00 || TransactionBody encoding
                  (signed through the policy layer: each component signs
                   M_i = "QORION/sig/v1\0" || policy || C || count || i || alg_i || len || msg)
tx id           = H(tx-id, TransactionBody encoding)
Merkle leaf     = H(merkle-leaf, SignedTransaction encoding)
```

## Validation

Stateless, given the sender's registered `PolicyPublicKey` `K` (`verify_signed`):
1. `version == 1` (other versions do not decode);
2. `chain_id ==` the node's chain id;
3. `policy == K.policy == envelope.policy`;
4. `sender == AccountId(K)`;
5. experimental policies only where the chain allows them (sender and created keys);
6. Transfer: `amount > 0`, `recipient != sender`; CreateAccount: `AccountId(public_key) != sender`;
7. `verify_with_policy(policy, K, signing message, envelope)` (strict AND).

Stateful (`check_context`), at inclusion height `h` with the sender's next nonce `n`:
`nonce == n` and `h <= valid_until`. Inclusion advances the sender's nonce (M2).

Not defined in version 1 (M2): balances and their checks, account existence, fees, the
maximum validity window, what CreateAccount does if the account exists.

## Sizes (bytes, tested)

| policy | signed Transfer | of which signatures | `PolicyPublicKey` | CreateAccount body |
|---|---:|---:|---:|---:|
| Ed25519 | 191 | 64 | 45 | 111 |
| ML-DSA-65 | 3 436 | 3 309 | 1 965 | 2 031 |
| SLH-DSA-SHA2-192s | 16 351 | 16 224 | 61 | 127 |
| SLH-DSA-SHA2-192f | 35 791 | 35 664 | 61 | 127 |
| Ed25519 + ML-DSA-65 (experimental) | 3 508 | 3 373 | 2 005 | 2 071 |

A Transfer body is 110 bytes; a signed transaction adds 4 (length) + the envelope.
