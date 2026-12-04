# ADR-0010: Hand-written canonical codec for consensus objects

Status: Accepted (M1, 2026-12-04)

## Context
ADR-0005 fixed the encoding of cryptographic objects and excluded JSON/serde for consensus
data; the general encoding for transactions and blocks was left to M1. Requirements: one
encoding per value (hashes and signatures are computed over encodings), total decoding (no
panic on any input), bounded allocation from untrusted input, stable across Rust and library
versions, specifiable in a few pages so other implementations can follow it.

Options considered:
* serde with bincode / postcard: compact and convenient, but canonicality depends on library
  configuration and version, the format is defined by the implementation, and derived code
  decides field order implicitly.
* SCALE (Parity), Borsh (NEAR): defined formats used by production chains; Borsh is designed
  for canonicality. Both bring a derive macro and a dependency whose format decisions we
  inherit (e.g. little-endian, variable-length compact integers in SCALE whose canonical form
  must be enforced separately).
* Protocol Buffers: explicitly not canonical (field order, unknown fields, default omission).
* A small hand-written codec: no dependency, every rule visible in ~300 lines.

## Decision
`qorion-codec`, hand-written, no dependencies: fixed-width big-endian unsigned integers,
`bool` as 0/1, `u32` length/count prefixes with a per-field maximum checked before allocation,
`Option` as 0/1 tag, enumerations with explicit tags, structures as fields in declared order,
no floats, no maps, top-level decodes must consume the input. `Encode`/`Decode` are
implemented by hand for each type (no derive macro): the field order is the specification
and is reviewed as such. Big-endian is kept for consistency with ADR-0005.

`qorion-crypto` keeps its own small encoder (ADR-0005) because it must not depend on other
QORION crates (architecture rule 1); transactions embed crypto encodings as bounded byte
strings and decode them with `qorion-crypto`'s strict decoders.

## Consequences
* The canonicality property ("decode succeeds ⇒ re-encoding gives the same bytes") is tested
  on random and mutated inputs for every consensus type (`qorion-codec` feature `fuzzing`).
  This is deterministic random testing; in addition, coverage-guided `cargo-fuzz` targets
  (nightly, `fuzz/`) check the same property for the transaction and crypto encodings.
* Hand-written impls can drift from the spec: each type has a byte-layout test against the
  specification.
* Encodings are a little larger than with variable-length integers (e.g. 8 bytes per nonce);
  EXP-003 quantifies the overhead, which is negligible next to post-quantum signatures.
