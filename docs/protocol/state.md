# Account state and state transition version 1

Status: M2, normative summary of RFC-0003 and, for the state root, RFC-0004 (state commitment
version 2). Implementation: `crates/qorion-state`, `crates/qorion-runtime`.

## State

```text
Account     = key: bytes(≤ 4096) PolicyPublicKey   the key that currently controls the account
            | nonce:u64                           the next transaction's nonce
            | balance:u128
snapshot    = count:u32 | (id:[32] | Account)*    ids strictly ascending
```

## State root (RFC-0004)

```text
LeafData   = id:[32] | key_commitment:[32] | nonce:u64 | balance:u128     (88 bytes)
leaf       = H(state-leaf, LeafData)        key_commitment = commitment of the current key
node(l, r) = H(state-node, l || r)
EMPTY      = H(state-empty, "")
T(∅, d) = EMPTY    T({x}, d) = leaf(x)    T(S, d) = node(T(S0, d+1), T(S1, d+1)) for |S| ≥ 2
state root = T(all accounts, 0)             S0/S1: ids whose bit d is 0/1 (bit 0 = MSB of byte 0)
StateProof = count:u32 (≤ 256) | sibling:[32]*count | tag:u8 | LeafData if tag = 1
```

The root depends only on the set of accounts. Verification of a proof, and why the terminal
leaf carries its full data: RFC-0004 §5. Known answers (from an independent Python
implementation): empty root `f2a32b47…77b3f796`; the five-leaf tree of the
`known_answers_from_an_independent_reference` test in `crates/qorion-state` has root
`2066d5c3…f160f240`.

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
