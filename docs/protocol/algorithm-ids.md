# Algorithm and signature-policy identifiers

QORION-assigned values (not IANA/OID). An identifier fixes the algorithm, the parameter set and
the encoding of keys and signatures. Values are never reused. Unknown values are rejected.
Source of truth in code: `qorion_crypto::AlgorithmId`, `qorion_crypto::SignaturePolicy`.

## AlgorithmId (u16, big-endian on the wire)

| value | name | kind | standard | public key | secret key (canonical form) | signature / ciphertext |
|---|---|---|---|---:|---|---:|
| 0x0101 | Ed25519 | signature | RFC 8032 (pure), strict verification | 32 | 32-byte seed | 64 |
| 0x0202 | ML-DSA-65 | signature | FIPS 204, pure, empty context, hedged | 1952 | 32-byte seed ξ | 3309 |
| 0x0303 | SLH-DSA-SHA2-192s | signature | FIPS 205, pure, empty context, hedged | 48 | 96 (SK.seed‖SK.prf‖PK.seed‖PK.root) | 16224 |
| 0x0304 | SLH-DSA-SHA2-192f | signature | FIPS 205, pure, empty context, hedged | 48 | 96 | 35664 |
| 0x1102 | ML-KEM-768 | KEM | FIPS 203 | 1184 | 64-byte seed d‖z | 1088 |

Ed25519 is classical and **not** quantum-resistant. ML-KEM is never a signature algorithm: the
type system and decoders reject KEM identifiers wherever a signature algorithm is required.

## SignaturePolicy (u16)

| value | name | components (all must verify) | status |
|---|---|---|---|
| 0x0001 | Ed25519 | Ed25519 | classical baseline; tests and benchmarks |
| 0x0002 | ML-DSA-65 | ML-DSA-65 | primary candidate |
| 0x0003 | SLH-DSA-SHA2-192s | SLH-DSA-SHA2-192s | research candidate |
| 0x0004 | SLH-DSA-SHA2-192f | SLH-DSA-SHA2-192f | research candidate |
| 0x0101 | Ed25519+ML-DSA-65 | Ed25519, ML-DSA-65 | **experimental** (RFC-0001) |

No policy for mainnet use has been chosen; that decision follows EXP-001/EXP-002.
