# Protocol hashing

Status: M1. Implementation: `crates/qorion-hashing`.

`H(domain, data) = SHA3-256(domain || 0x00 || data)`, `domain` an ASCII string without `0x00`
from this registry. Adding a domain is a protocol change; changing one is a breaking change.

| domain | input | use |
|---|---|---|
| `QORION/tx-id/v1` | `TransactionBody` encoding | transaction id (excludes signatures) |
| `QORION/tx-signing/v1` | (prefix only, see below) | message passed to the signature policy layer |
| `QORION/merkle-leaf/v1` | leaf data (a `SignedTransaction` encoding) | Merkle leaf |
| `QORION/merkle-node/v1` | left hash ‖ right hash | Merkle interior node |
| `QORION/merkle-empty/v1` | empty | root of an empty tree |

The transaction signing message is not a hash: it is `"QORION/tx-signing/v1" || 0x00 ||
TransactionBody encoding`, signed by the policy layer (each algorithm hashes internally).

Defined in `qorion-crypto` (not here, rule 1): `QORION/key-commitment/v1\0` (key commitment =
account id) and `QORION/sig/v1\0` (component messages), RFC-0001.

Known answer: `H(QORION/tx-id/v1, "abc") =
ece546031a3c69c1711aa5767e2b40ace0617efa33f36beb94895ec68da14d90` (Python `hashlib`).
