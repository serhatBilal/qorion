# ADR-0006: Strict AND hybrid policy with key commitment and domain separation

Status: Accepted, **experimental** (M0, 2026-12-04). Full design: `docs/rfc/RFC-0001-hybrid-signatures.md`.

## Context
A hybrid Ed25519 + ML-DSA-65 signature should remain unforgeable while at least one component
is unbroken. That holds only if the verifier requires both, components cannot be stripped or
replayed under another policy, and each component is bound to the whole composite key.

## Decision
* Policy `0x0101` requires **both** signatures (no OR policy exists or will be added implicitly).
* Each component signs `"QORION/sig/v1\0" | policy | key_commitment | count | index | algorithm |
  len(msg) | msg`, where `key_commitment = SHA3-256("QORION/key-commitment/v1\0" |
  encoded policy public key)`.
* The verifier takes the expected policy from its own state (account record), never from the
  envelope.

## Consequences
* Stripping (presenting one half as a single-algorithm signature) and component swaps fail.
* Mutation testing (M0) showed that the envelope-policy check and the policy identifier inside
  the component message are currently **redundant** with other checks (distinct component lists
  per policy; the commitment contains the policy). They are kept as defence in depth and become
  load-bearing if two policies ever share a component list.
* Hybrid signing is an experiment, not a production security claim.
