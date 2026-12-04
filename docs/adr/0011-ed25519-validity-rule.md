# ADR-0011: One Ed25519 validity rule for consensus

Status: Accepted (M1, 2026-12-04). Evidence: EXP-002.

## Context
EXP-002 ran the ed25519-speccheck and Wycheproof vectors through both providers. AWS-LC 1.19.0
accepted signatures with a small-order public key `A` or a small-order `R` (speccheck cases
0–2; Wycheproof tcId 152–159) that RustCrypto's `verify_strict` rejects. Nodes using
different providers would disagree on block validity. CreateAccount registers keys without
proof of possession (RFC-0002), so an attacker could register a small-order key and split the
network on purpose.

Options: (a) adopt the permissive rule (accept small-order components) in both providers;
(b) adopt a strict rule in both; (c) adopt ZIP-215 (cofactored equation, permissive encodings,
designed for batch-verification compatibility).

## Decision
QORION Ed25519 validity rule v1 = the rule of `ed25519-dalek` 3.0.0 `verify_strict`:
`A` and `R` must decode to curve points; neither may be of small order; `S < L`; cofactorless
equation, with `R` compared by its encoding. Executable specification: the twelve speccheck
cases (only case 3 accepted) and the 210 Wycheproof EdDSA vectors (both providers give the
same decision on every one; `valid`/`invalid` vectors as expected).

The AWS-LC provider enforces the point conditions before calling AWS-LC, using
`curve25519-dalek` 5.1.0 (decompression, `is_small_order`); nothing is implemented in QORION.
`qorion_crypto::conformance::ed25519_validity_rule` holds every provider to the rule.

Reasons for strict over permissive: honest key generation (`A = [a]B`) and honest signing
(`R = [r]B`) never produce small-order points, so no honest signature is rejected; small-order
keys make signatures meaningless (a small-order `A` with `S = 0` verifies for many messages).
ZIP-215 was not chosen because QORION does not batch-verify Ed25519 and the cofactorless
equation is what both providers already implement; it remains an option if batch verification
is introduced (that would be a new rule version).

## Consequences
* The two providers agree on all 222 vectors; the rule is part of the protocol, not of a
  library choice. A future provider must pass the conformance test.
* Differential testing of these particular checks is no longer independent (both use dalek
  code for them); AWS-LC still independently checks `S < L` and the equation.
* Not covered by the vectors: behaviour on non-canonical encodings beyond speccheck cases 8–11
  (both reject). Further vectors (e.g. from ZIP-215's test set) are a follow-up.
* **Amendment (2026-12-04, M2 design):** the same point rule applies to key registration.
  `validate_public_key` for Ed25519 requires `A` to decompress and not be of small order, in
  every provider. Writing M2's key-registration rules showed that AWS-LC alone checked only the
  key's length, while RustCrypto rejected non-points and small-order keys: a second provider
  disagreement, this time on whether CreateAccount (and key rotation) is valid. A
  non-decompressible key, half of all 32-byte strings, triggers it with no special effort.
  The AWS-LC provider now applies the check (`curve25519-dalek`), the conformance test covers
  it (small-order key, a non-point, a mixed-order key), and the `ed25519_agreement` fuzz target
  compares key validity too. Mutation check: with the AWS-LC check removed, the fuzzer reports
  the disagreement within seconds.
