//! Block format version 1 (RFC-0003, `docs/protocol/block.md`).
//!
//! ```text
//! BlockHeader = version:u16 (=1) | chain_id:u64 | height:u64 | parent:[32]
//!             | tx_count:u32 | tx_root:[32] | state_root:[32]
//! Block       = BlockHeader | count:u32 (≤ MAX_BLOCK_TXS) | SignedTransaction*
//!
//! block id    = H(BlockHeader, BlockHeader encoding)
//! tx_root     = MTH([H(MerkleLeaf, SignedTransaction encoding) for each transaction])
//! state_root  = root of the state after executing the block (qorion-state)
//! ```
//!
//! The header commits to the transactions (`tx_root`, and their number `tx_count`, which an
//! inclusion proof needs from an authenticated source, `docs/protocol/merkle.md`), to the
//! post-state (`state_root`) and to the previous block (`parent`, the parent's id; for the
//! genesis block the hash of the genesis configuration). There is no timestamp, proposer or
//! signature: a single-node chain needs none, and block authentication by consensus (M4) is a
//! separate structure (a certificate over the block id), not a header field.

use qorion_codec::{CodecError, Decode, Encode, Reader, Writer, decode_exact, encode_to_vec};
use qorion_hashing::{Domain, Hash32, hash};
use qorion_primitives::{ChainId, Height};
use qorion_transaction::SignedTransaction;

/// The block format version defined by RFC-0003.
pub const BLOCK_VERSION: u16 = 1;

/// Decoder bound on the number of transactions in a block. The binding limit is the chain's
/// `max_block_bytes`; this only bounds what a decoder accepts.
pub const MAX_BLOCK_TXS: usize = 1 << 16;

/// The block header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Format version; [`BLOCK_VERSION`].
    pub version: u16,
    /// The chain the block belongs to.
    pub chain_id: ChainId,
    /// Height; the genesis block has height 0.
    pub height: Height,
    /// Id of the parent block; for genesis, the hash of the genesis configuration.
    pub parent: Hash32,
    /// Number of transactions.
    pub tx_count: u32,
    /// Merkle root of the transactions' leaf hashes.
    pub tx_root: Hash32,
    /// State root after executing the block.
    pub state_root: Hash32,
}

impl Encode for BlockHeader {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.u16(self.version);
        self.chain_id.encode(w)?;
        self.height.encode(w)?;
        self.parent.encode(w)?;
        w.u32(self.tx_count);
        self.tx_root.encode(w)?;
        self.state_root.encode(w)
    }
}

impl Decode for BlockHeader {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        if version != BLOCK_VERSION {
            return Err(CodecError::UnknownTag {
                what: "block version",
                tag: version,
            });
        }
        Ok(Self {
            version,
            chain_id: ChainId::decode(r)?,
            height: Height::decode(r)?,
            parent: Hash32::decode(r)?,
            tx_count: r.u32()?,
            tx_root: Hash32::decode(r)?,
            state_root: Hash32::decode(r)?,
        })
    }
}

impl BlockHeader {
    /// Encoded size in bytes.
    pub const ENCODED_LEN: usize = 2 + 8 + 8 + 32 + 4 + 32 + 32;

    /// The block id: `H(BlockHeader, encoding)`.
    ///
    /// # Errors
    /// Encoding failure (not possible for a header).
    pub fn id(&self) -> Result<Hash32, CodecError> {
        Ok(hash(Domain::BlockHeader, &[&encode_to_vec(self)?]))
    }
}

/// A block: header and transactions, in execution order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The header.
    pub header: BlockHeader,
    /// The transactions.
    pub txs: Vec<SignedTransaction>,
}

impl Encode for Block {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.header.encode(w)?;
        qorion_codec::encode_seq(w, &self.txs, MAX_BLOCK_TXS)
    }
}

impl Decode for Block {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            header: BlockHeader::decode(r)?,
            txs: qorion_codec::decode_seq(r, MAX_BLOCK_TXS)?,
        })
    }
}

impl Block {
    /// The canonical encoding.
    ///
    /// # Errors
    /// Encoding failure, or more than [`MAX_BLOCK_TXS`] transactions.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        encode_to_vec(self)
    }

    /// Decode a complete block (canonical encoding only).
    ///
    /// # Errors
    /// Malformed, non-canonical or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        decode_exact(bytes)
    }

    /// The block id (its header's id).
    ///
    /// # Errors
    /// As [`BlockHeader::id`].
    pub fn id(&self) -> Result<Hash32, CodecError> {
        self.header.id()
    }
}

/// Leaf hashes of `txs` (one per transaction, over its full signed encoding).
///
/// # Errors
/// Encoding failure.
pub fn tx_leaves(txs: &[SignedTransaction]) -> Result<Vec<Hash32>, CodecError> {
    txs.iter()
        .map(|t| encode_to_vec(t).map(|b| qorion_merkle::leaf_hash(&b)))
        .collect()
}

/// The transaction root of `txs`.
///
/// # Errors
/// Encoding failure.
pub fn tx_root(txs: &[SignedTransaction]) -> Result<Hash32, CodecError> {
    Ok(qorion_merkle::root(&tx_leaves(txs)?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn header() -> BlockHeader {
        BlockHeader {
            version: BLOCK_VERSION,
            chain_id: ChainId(7),
            height: Height(3),
            parent: Hash32([1; 32]),
            tx_count: 0,
            tx_root: qorion_merkle::empty_root(),
            state_root: Hash32([2; 32]),
        }
    }

    #[test]
    fn header_layout_and_id() {
        let h = header();
        let b = encode_to_vec(&h).unwrap();
        assert_eq!(b.len(), BlockHeader::ENCODED_LEN);
        assert_eq!(&b[..2], &[0, 1]);
        assert_eq!(&b[2..10], &7u64.to_be_bytes());
        assert_eq!(&b[10..18], &3u64.to_be_bytes());
        assert_eq!(decode_exact::<BlockHeader>(&b).unwrap(), h);
        // every byte of the header changes the id
        let id = h.id().unwrap();
        for i in 2..b.len() {
            let mut m = b.clone();
            m[i] ^= 1;
            let h2 = decode_exact::<BlockHeader>(&m).unwrap();
            assert_ne!(h2.id().unwrap(), id, "byte {i}");
        }
        // other versions do not decode
        let mut v2 = b.clone();
        v2[1] = 2;
        assert!(decode_exact::<BlockHeader>(&v2).is_err());
    }

    #[test]
    fn empty_block_round_trip_and_bounds() {
        let blk = Block {
            header: header(),
            txs: vec![],
        };
        let b = blk.to_bytes().unwrap();
        assert_eq!(b.len(), BlockHeader::ENCODED_LEN + 4);
        assert_eq!(Block::from_bytes(&b).unwrap(), blk);
        let mut trailing = b.clone();
        trailing.push(0);
        assert!(Block::from_bytes(&trailing).is_err());
        // a transaction count larger than the input is rejected before allocation
        let mut lying = b[..BlockHeader::ENCODED_LEN].to_vec();
        lying.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(Block::from_bytes(&lying).is_err());
        assert_eq!(tx_root(&[]).unwrap(), qorion_merkle::empty_root());
    }
}
