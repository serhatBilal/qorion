# Canonical encoding of cryptographic objects (version 1)

Status: M0. Scope: keys, signatures, ciphertexts, signature envelopes, policy public keys. The
general transaction/block encoding is `qorion-codec` (`docs/protocol/codec.md`, ADR-0010),
which embeds these objects as bounded byte strings.

All integers are unsigned big-endian. There are no optional fields, padding or alternative
forms: every value has exactly one encoding.

## Object

```text
version:u8 = 0x01
tag:u8              1 PublicKey | 2 SecretKey | 3 Signature | 4 Ciphertext
algorithm:u16       AlgorithmId
length:u32          must equal the algorithm's fixed size for this object type
bytes[length]       the algorithm's standard encoding (FIPS 203/204/205, RFC 8032)
```

## Composite objects

```text
SignatureEnvelope  = 0x01 | tag 5 | policy:u16 | count:u8 | Signature object × count
PolicyPublicKey    = 0x01 | tag 6 | policy:u16 | count:u8 | PublicKey object × count
```

`count` must equal the policy's number of components, and the i-th object's algorithm must equal
the policy's i-th component.

## Decoding rules

A decoder rejects: an unknown version; a wrong tag; an unregistered algorithm or policy; a KEM
algorithm where a signature is expected (and vice versa); a length different from the fixed
size; truncated input; trailing bytes. Secret keys decode into zeroizing buffers.

## Derived values

```text
key_commitment = SHA3-256("QORION/key-commitment/v1\0" || PolicyPublicKey encoding)
component message i = "QORION/sig/v1\0" || policy:u16 || key_commitment[32] || count:u8
                      || i:u8 || algorithm_i:u16 || len(msg):u64 || msg
```

See RFC-0001 for the rationale.
