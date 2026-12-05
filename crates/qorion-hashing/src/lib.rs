//! Domain-separated hashing (`docs/protocol/hashing.md`).
//!
//! Every protocol hash is `SHA3-256(domain || 0x00 || data)`, where `domain` is one of the
//! registered ASCII strings in [`Domain`] (none contains `0x00`, so the separator makes the
//! prefix unambiguous) and `data` is a canonical encoding. Two different domains therefore
//! never produce the same input to SHA3-256, so a hash computed for one purpose cannot be
//! presented as a hash for another. SHA3-256 comes from the RustCrypto `sha3` crate
//! (ADR-0004); nothing is implemented here.

use qorion_codec::{CodecError, Decode, Encode, Reader, Writer};
use sha3::{Digest, Sha3_256};

/// A 32-byte protocol hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Hash32(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl Encode for Hash32 {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.0.encode(w)
    }
}

impl Decode for Hash32 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self(r.array()?))
    }
}

/// The registered hash domains. Adding one is a protocol change (RFC); changing one is a
/// breaking change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Domain {
    /// Transaction identifier: hash of the unsigned transaction body.
    TxId,
    /// Message signed for a transaction (input to the signature policy layer).
    TxSigning,
    /// Merkle leaf: hash of a signed transaction's full encoding.
    MerkleLeaf,
    /// Merkle interior node.
    MerkleNode,
    /// Root of an empty Merkle tree.
    MerkleEmpty,
    /// Block identifier: hash of a block header's encoding (RFC-0003).
    BlockHeader,
    /// A leaf of the state tree: `H(StateLeaf, LeafData encoding)` (RFC-0004).
    StateLeaf,
    /// An interior node of the state tree: `H(StateNode, left || right)` (RFC-0004).
    StateNode,
    /// The empty state subtree: `H(StateEmpty, "")` (RFC-0004).
    StateEmpty,
    /// The genesis configuration; its hash is the genesis block's `parent` field.
    Genesis,
    /// Integrity check of a record in a node's local storage (not part of the protocol, but
    /// registered here so that it cannot collide with a protocol domain).
    StorageRecord,
    /// A peer's Hello: the message its hybrid key signs over the TLS exporter (RFC-0005 §3).
    P2pAuth,
    /// The devnet authority's seal over a block id (RFC-0005 §5).
    BlockSeal,
}

impl Domain {
    /// Every domain, for uniqueness tests.
    pub const ALL: [Domain; 13] = [
        Self::TxId,
        Self::TxSigning,
        Self::MerkleLeaf,
        Self::MerkleNode,
        Self::MerkleEmpty,
        Self::BlockHeader,
        Self::StateLeaf,
        Self::StateNode,
        Self::StateEmpty,
        Self::Genesis,
        Self::StorageRecord,
        Self::P2pAuth,
        Self::BlockSeal,
    ];

    /// The ASCII domain string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TxId => "QORION/tx-id/v1",
            Self::TxSigning => "QORION/tx-signing/v1",
            Self::MerkleLeaf => "QORION/merkle-leaf/v1",
            Self::MerkleNode => "QORION/merkle-node/v1",
            Self::MerkleEmpty => "QORION/merkle-empty/v1",
            Self::BlockHeader => "QORION/block-header/v1",
            Self::StateLeaf => "QORION/state-leaf/v1",
            Self::StateNode => "QORION/state-node/v1",
            Self::StateEmpty => "QORION/state-empty/v1",
            Self::Genesis => "QORION/genesis/v1",
            Self::StorageRecord => "QORION/storage-record/v1",
            Self::P2pAuth => "QORION/p2p-auth/v1",
            Self::BlockSeal => "QORION/block-seal/v1",
        }
    }

    /// `domain || 0x00`: the prefix of every input hashed in this domain.
    #[must_use]
    pub fn prefix(self) -> Vec<u8> {
        let mut v = self.as_str().as_bytes().to_vec();
        v.push(0);
        v
    }
}

/// `SHA3-256(domain || 0x00 || part_0 || part_1 || ...)`.
#[must_use]
pub fn hash(domain: Domain, parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha3_256::new();
    h.update(domain.as_str().as_bytes());
    h.update([0u8]);
    for p in parts {
        h.update(p);
    }
    Hash32(h.finalize().into())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn domains_are_distinct_ascii_without_nul() {
        for (i, a) in Domain::ALL.iter().enumerate() {
            assert!(a.as_str().is_ascii() && !a.as_str().contains('\0'));
            for b in Domain::ALL.iter().skip(i + 1) {
                assert_ne!(a.as_str(), b.as_str());
            }
        }
    }

    #[test]
    fn known_answer() {
        // SHA3-256("QORION/tx-id/v1\0abc"), computed independently with Python hashlib
        let h = hash(Domain::TxId, &[b"abc"]);
        assert_eq!(format!("{h:?}"), format!("Hash32({})", KAT_TXID_ABC));
    }

    #[test]
    fn parts_concatenate_and_domains_separate() {
        assert_eq!(
            hash(Domain::TxId, &[b"ab", b"c"]),
            hash(Domain::TxId, &[b"abc"])
        );
        assert_ne!(
            hash(Domain::TxId, &[b"abc"]),
            hash(Domain::TxSigning, &[b"abc"])
        );
        let mut prefixed = Domain::TxId.prefix();
        prefixed.extend_from_slice(b"abc");
        let direct: [u8; 32] = Sha3_256::digest(&prefixed).into();
        assert_eq!(hash(Domain::TxId, &[b"abc"]).0, direct);
    }

    const KAT_TXID_ABC: &str = "ece546031a3c69c1711aa5767e2b40ace0617efa33f36beb94895ec68da14d90";
}
