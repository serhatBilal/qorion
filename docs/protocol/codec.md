# Canonical codec (version 1)

Status: M1. Implementation: `crates/qorion-codec`. Decision: ADR-0010.

| type | encoding |
|---|---|
| `u8`, `u16`, `u32`, `u64`, `u128` | fixed width, unsigned, big-endian |
| `bool` | one byte: `0x00` false, `0x01` true; other values rejected |
| `[u8; N]` | the `N` bytes |
| byte string (max `M`) | `len:u32` then `len` bytes; `len > M` rejected before reading |
| sequence of `T` (max `M`) | `count:u32` then `count` encodings of `T`; `count > M` rejected |
| `Option<T>` | `0x00`, or `0x01` then `T`; other tags rejected |
| enumeration | explicit tag (`u8` or `u16`, stated per type) then the variant's fields; unknown tags rejected |
| structure | fields in the documented order, nothing in between |

There are no floating-point types, no maps (a set is a sequence with a stated sort order and
no duplicates, checked by the decoder of that type), no padding, no variable-length integers
and no alternative forms. A top-level decode must consume all input.

**Canonicality property** (tested for every consensus type): for every byte string `b`, if
`b` decodes to `v` then `encode(v) == b`. Decoding never panics.

Embedded cryptographic objects (keys, signature envelopes) are carried as byte strings whose
content is the encoding of `docs/protocol/encoding.md`, decoded with that format's strict
rules (exact length, no trailing bytes).
