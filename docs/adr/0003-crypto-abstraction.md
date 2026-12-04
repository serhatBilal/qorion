# ADR-0003: Algorithm-independent crypto SDK; raw providers, policy layer for protocol use

Status: Accepted (M0, 2026-12-04)

## Context
The specification requires replaceable cryptographic implementations, explicit algorithm
identifiers, a reusable SDK that does not depend on the blockchain, and no cryptographic
primitives written from scratch.

## Decision
* `qorion-crypto` contains only interfaces, identifiers, typed containers, encodings and
  signature policies. It has two dependencies: `sha3` (key commitments) and `zeroize`.
* Providers (`qorion-crypto-provider-*`) implement `SignatureProvider` / `KemProvider` around
  existing implementations. Blockchain crates will depend on the traits, never on a provider.
* Providers sign and verify **raw** bytes. Domain separation, policy identifiers, algorithm
  identifiers and key commitments are added by `qorion_crypto::policy`, the only interface
  protocol code may use for transaction signatures. Keeping this in one provider-independent
  place means every provider gets identical message formatting.
* `PreparedSigner` lets a holder parse/expand a secret key once (wallet, validator); the
  expanded key stays inside the provider type and is zeroized by the underlying crate.
* A provider-independent conformance suite (`qorion-crypto`, feature `conformance`) is run by
  every provider's tests.

## Consequences
* Replacing a provider does not touch protocol code; adding one means passing the conformance
  suite and the differential tests.
* The raw interface exists and could be misused; it is documented as such and the policy layer
  is what the transaction crate (M1) will use.
