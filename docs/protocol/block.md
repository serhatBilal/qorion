# Block format version 1

Status: M2, normative summary of RFC-0003. Implementation: `crates/qorion-block`. Encoding
rules: `docs/protocol/codec.md`.

```text
BlockHeader = version:u16 (= 0x0001)
            | chain_id:u64
            | height:u64          genesis = 0
            | parent:[32]         parent block id; genesis: H(genesis, Genesis encoding)
            | tx_count:u32        number of transactions
            | tx_root:[32]        MTH of the transactions' leaf hashes (docs/protocol/merkle.md)
            | state_root:[32]     root of the state after this block (docs/protocol/state.md)
Block       = BlockHeader | count:u32 (≤ 65 536) | SignedTransaction*   (in execution order)

block id    = H(block-header, BlockHeader encoding)
leaf(tx)    = H(merkle-leaf, SignedTransaction encoding)
```

| size | bytes |
|---|---:|
| header | 118 |
| empty block | 122 |
| block | 122 + Σ signed transaction sizes |

Validity (besides decoding canonically): `chain_id` is the chain's; `height` is the parent's
+ 1; `parent` is the parent's id; encoded size ≤ the chain's `max_block_bytes`;
`tx_count = count`; `tx_root` matches; every transaction executes and `state_root` matches
(`docs/protocol/state.md`). Other versions do not decode.

No timestamp, proposer or signature in version 1 (RFC-0003 §2).
