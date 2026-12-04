# Account state and state transition version 1

Status: M2, normative summary of RFC-0003. Implementation: `crates/qorion-state`,
`crates/qorion-runtime`.

## State

```text
Account     = key: bytes(≤ 4096) PolicyPublicKey   the key that currently controls the account
            | nonce:u64                           the next transaction's nonce
            | balance:u128
entry(id,a) = H(state-entry, id || Account encoding)
state root  = MTH([H(merkle-leaf, entry(id, a)) for (id, a) in ascending id order])
snapshot    = count:u32 | (id:[32] | Account)*    ids strictly ascending
```

An account's id is the commitment to the key it was created with (RFC-0001); RotateKey changes
`key`, never the id. Accounts are never deleted.

## Genesis

```text
ChainParams    = chain_id:u64 | allow_experimental:bool | max_block_bytes:u32
GenesisAccount = key: bytes(≤ 4096) PolicyPublicKey | balance:u128
Genesis        = ChainParams | count:u32 (≤ 65 536) | GenesisAccount*
```

Valid if: 122 ≤ `max_block_bytes` ≤ 64 MiB; every key passes registration validation and the
experimental-policy rule; account ids are distinct; the total balance fits in `u128`. Genesis
block: height 0, `parent = H(genesis, Genesis encoding)`, no transactions, `state_root` of the
initial accounts.

## Transaction execution (at height h)

With `S` the sender's account:

1. `S` exists, else `UnknownSender`;
2. RFC-0002 stateless checks and signatures with `S.key` (`docs/protocol/transaction.md`);
3. `nonce == S.nonce` and `h ≤ valid_until`;
4. Transfer: recipient exists (`UnknownRecipient`); `S.balance ≥ amount`
   (`InsufficientBalance`); recipient balance + amount ≤ `u128::MAX` (`BalanceOverflow`).
   CreateAccount: key passes registration validation (`InvalidKey`); `AccountId(key)` does not
   exist (`AccountExists`); new account: nonce 0, balance 0.
   RotateKey: new key passes registration validation; `S.key = new_key`;
5. `S.nonce += 1` (`NonceExhausted` if `S.nonce = u64::MAX`).

Checks precede writes: a transaction has all its effects or none.

**Registration validation**: the key's components match its policy, and each component passes
the provider's `validate_public_key`. For Ed25519 that means a curve point not of small order
(ADR-0011). All conforming providers decide alike (conformance test, `ed25519_agreement`
fuzz target).

## Block execution

Header checks (`docs/protocol/block.md`), then the transactions in order on a copy-on-write
overlay, then `state_root`. Any failure invalidates the whole block and leaves the state
unchanged. There are no failed-but-included transactions.

Determinism: no clock, randomness, floating point or unordered iteration; checked arithmetic.
The provider must support every policy the chain allows.
