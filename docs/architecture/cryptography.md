# Cryptographic architecture

## Layers

```text
protocol code (M1+) ──► qorion_crypto::policy      domain separation, key commitment, AND policies
                         │  PolicySigner / verify_with_policy / SignatureEnvelope / PolicyPublicKey
                         ▼
                    qorion_crypto::provider        SignatureProvider, KemProvider, PreparedSigner
                         │                          (raw bytes in, raw bytes out)
                         ▼
          qorion-crypto-provider-rust | qorion-crypto-provider-aws-lc | (future providers)
                         │
                         ▼
      ed25519-dalek, ml-dsa, slh-dsa, ml-kem      aws-lc-rs (AWS-LC)
```

## Types (`qorion-crypto`)

| type | purpose |
|---|---|
| `AlgorithmId`, `AlgorithmKind` | registered algorithm + parameter set + encoding; signature vs KEM |
| `PublicKey`, `Signature`, `Ciphertext` | fixed-size byte containers checked against the algorithm |
| `SecretKey`, `SharedSecret` | zeroized on drop, not `Clone`, redacted `Debug` |
| `CryptoError` | every failure; never contains key material or messages |
| `SignatureProvider`, `KemProvider`, `CryptoProvider` | provider interfaces |
| `PreparedSigner` | a parsed/expanded secret key held by a provider |
| `SignaturePolicy` | registered sets of algorithms that must all sign |
| `PolicyPublicKey`, `PolicySecretKey`, `PolicySigner`, `SignatureEnvelope` | account-level keys and signatures |

The specification's `CryptoProvider` is the combination of `SignatureProvider` and
`KemProvider` (blanket implementation). Key serialisation and deserialisation are
provider-independent (`encode`/`decode` on the types, `docs/protocol/encoding.md`); semantic key
validation is provider-specific (`SignatureProvider::validate_public_key`).

## Secret handling
* Secret keys are seeds where the standard defines one (ADR-0007).
* `Zeroizing` buffers in QORION code; upstream `zeroize` features enabled so expanded keys
  inside providers are wiped on drop (`ed25519-dalek`, `ml-dsa`, `slh-dsa`, `ml-kem`; AWS-LC
  cleanses keys when freeing them).
* No logging in the crypto crates at all.

## What is deliberately absent
* No primitive implementations, no custom algorithms, no OR policies, no implicit defaults for
  unknown identifiers, no FIPS claims, no "quantum-proof" claims.
