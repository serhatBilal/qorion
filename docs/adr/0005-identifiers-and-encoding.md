# ADR-0005: QORION algorithm identifiers and a canonical binary encoding

Status: Accepted (M0, 2026-12-04)

## Context
Consensus-critical data must have exactly one encoding. JSON is not canonical (key order,
whitespace, number formats) and serde formats are not designed as stable consensus encodings.

## Decision
* `AlgorithmId` (u16) names algorithm + parameter set + key/signature encoding; registry in
  `docs/protocol/algorithm-ids.md`; values are never reused; unknown values are rejected.
* `SignaturePolicy` (u16) names a set of algorithms that must all sign.
* Cryptographic objects use a hand-written, big-endian, length-prefixed format:
  `version:u8 | tag:u8 | algorithm:u16 | length:u32 | bytes` (`docs/protocol/encoding.md`).
  Decoders reject unknown versions, wrong tags, wrong kinds, non-fixed lengths, truncation and
  trailing bytes.
* The general consensus encoding for transactions and blocks (`qorion-codec`) is decided in M1;
  this ADR fixes only the crypto objects and the rule "no JSON/serde for consensus data".
  serde/JSON remain allowed for configuration and reports (e.g. EXP-001 output).

## Consequences
* Each crypto object has one encoding; property tests and fuzzing of the decoders follow (M1).
* A future encoding change gets a new version byte, never a silent reinterpretation.
