//! Frames and messages (RFC-0005 §4).
//!
//! ```text
//! Frame = length:u32 | type:u8 | payload       length = 1 + payload length
//! ```
//!
//! [`FrameReader`] checks the type and the type's maximum from the 5-byte head, before the
//! payload is buffered, and decodes payloads with the canonical codec (`decode_exact`).

use qorion_block::Block;
use qorion_codec::{CodecError, Decode, Encode, Reader, Writer, decode_exact, encode_to_vec};
use qorion_crypto::{PolicyPublicKey, SignatureEnvelope};
use qorion_hashing::Hash32;
use qorion_transaction::{MAX_POLICY_PUBLIC_KEY_BYTES, SignedTransaction};

use crate::NetError;

/// Protocol version carried in the Hello.
pub const PROTOCOL_VERSION: u16 = 1;
/// Bytes of a frame head (`length:u32 | type:u8`).
pub const FRAME_HEAD: usize = 5;
/// Maximum Hello payload.
pub const MAX_HELLO_BYTES: usize = 16_384;
/// Maximum encoded signature envelope in a Hello.
pub const MAX_HELLO_SIGNATURE_BYTES: usize = 8_192;
/// Maximum encoded seal (signature envelope) of a sealed block.
pub const MAX_SEAL_BYTES: usize = 16_384;
/// Maximum Transaction payload.
pub const MAX_TRANSACTION_BYTES: usize = 49_152;
/// Status payload length.
pub const STATUS_BYTES: usize = 40;
/// GetBlocks payload length.
pub const GET_BLOCKS_BYTES: usize = 10;
/// Most blocks one GetBlocks may ask for.
pub const MAX_GET_BLOCKS: u16 = 16;

const T_HELLO: u8 = 1;
const T_STATUS: u8 = 2;
const T_TRANSACTION: u8 = 3;
const T_BLOCK: u8 = 4;
const T_GET_BLOCKS: u8 = 5;

/// Which end of the TLS connection a Hello comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The dialling side (TLS client), encoded 0.
    Client,
    /// The accepting side (TLS server), encoded 1.
    Server,
}

impl Role {
    /// The encoding.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Client => 0,
            Self::Server => 1,
        }
    }

    /// The other end.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// The first message in each direction (RFC-0005 §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// [`PROTOCOL_VERSION`].
    pub version: u16,
    /// The genesis block id of the sender's chain.
    pub chain: Hash32,
    /// The sender's end of the TLS connection.
    pub role: Role,
    /// The sender's key.
    pub key: PolicyPublicKey,
    /// Hybrid signature over `H(p2p-auth, exporter | version | chain | role)`.
    pub signature: SignatureEnvelope,
}

impl Encode for Hello {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.u16(self.version);
        self.chain.encode(w)?;
        w.u8(self.role.to_u8());
        let key = self
            .key
            .encode()
            .map_err(|_| CodecError::InvalidValue("policy public key"))?;
        w.bytes(&key, MAX_POLICY_PUBLIC_KEY_BYTES)?;
        let sig = self
            .signature
            .encode()
            .map_err(|_| CodecError::InvalidValue("signature envelope"))?;
        w.bytes(&sig, MAX_HELLO_SIGNATURE_BYTES)
    }
}

impl Decode for Hello {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        let chain = Hash32::decode(r)?;
        let role = match r.u8()? {
            0 => Role::Client,
            1 => Role::Server,
            _ => return Err(CodecError::InvalidValue("role")),
        };
        let key = PolicyPublicKey::decode(r.bytes(MAX_POLICY_PUBLIC_KEY_BYTES)?)
            .map_err(|_| CodecError::InvalidValue("policy public key"))?;
        let signature = SignatureEnvelope::decode(r.bytes(MAX_HELLO_SIGNATURE_BYTES)?)
            .map_err(|_| CodecError::InvalidValue("signature envelope"))?;
        Ok(Self {
            version,
            chain,
            role,
            key,
            signature,
        })
    }
}

/// A node's chain position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// Height of its last block.
    pub height: u64,
    /// Id of that block.
    pub tip: Hash32,
}

impl Encode for Status {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.u64(self.height);
        self.tip.encode(w)
    }
}

impl Decode for Status {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            height: r.u64()?,
            tip: Hash32::decode(r)?,
        })
    }
}

/// A request for the blocks at heights `from ..`, at most `count` (1 ..= [`MAX_GET_BLOCKS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetBlocks {
    /// First height.
    pub from: u64,
    /// Number of blocks.
    pub count: u16,
}

impl Encode for GetBlocks {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        if self.count == 0 || self.count > MAX_GET_BLOCKS {
            return Err(CodecError::InvalidValue("GetBlocks count"));
        }
        w.u64(self.from);
        w.u16(self.count);
        Ok(())
    }
}

impl Decode for GetBlocks {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let from = r.u64()?;
        let count = r.u16()?;
        if count == 0 || count > MAX_GET_BLOCKS {
            return Err(CodecError::InvalidValue("GetBlocks count"));
        }
        Ok(Self { from, count })
    }
}

/// A block with the authority's seal (RFC-0005 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBlock {
    /// The block.
    pub block: Block,
    /// The authority's signature over `H(block-seal, chain | block id)`.
    pub seal: SignatureEnvelope,
}

impl Encode for SealedBlock {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.block.encode(w)?;
        let seal = self
            .seal
            .encode()
            .map_err(|_| CodecError::InvalidValue("seal"))?;
        w.bytes(&seal, MAX_SEAL_BYTES)
    }
}

impl Decode for SealedBlock {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let block = Block::decode(r)?;
        let seal = SignatureEnvelope::decode(r.bytes(MAX_SEAL_BYTES)?)
            .map_err(|_| CodecError::InvalidValue("seal"))?;
        Ok(Self { block, seal })
    }
}

/// A protocol message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Type 1.
    Hello(Hello),
    /// Type 2.
    Status(Status),
    /// Type 3.
    Transaction(SignedTransaction),
    /// Type 4.
    Block(SealedBlock),
    /// Type 5.
    GetBlocks(GetBlocks),
}

/// Frame size limits that depend on the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    block_payload: usize,
}

impl Limits {
    /// Limits for a chain whose blocks are at most `max_block_bytes` (a genesis parameter).
    #[must_use]
    pub fn new(max_block_bytes: u32) -> Self {
        let block = usize::try_from(max_block_bytes).unwrap_or(usize::MAX);
        Self {
            // the seal's length prefix (4) and the seal itself
            block_payload: block.saturating_add(4).saturating_add(MAX_SEAL_BYTES),
        }
    }

    /// The largest Block frame, head included.
    #[must_use]
    pub fn max_block_frame(&self) -> usize {
        self.block_payload.saturating_add(FRAME_HEAD)
    }

    /// The maximum payload of frame type `t`; `None` for an unknown type.
    #[must_use]
    pub fn max_payload(&self, t: u8) -> Option<usize> {
        match t {
            T_HELLO => Some(MAX_HELLO_BYTES),
            T_STATUS => Some(STATUS_BYTES),
            T_TRANSACTION => Some(MAX_TRANSACTION_BYTES),
            T_BLOCK => Some(self.block_payload),
            T_GET_BLOCKS => Some(GET_BLOCKS_BYTES),
            _ => None,
        }
    }
}

impl Message {
    /// The frame type.
    #[must_use]
    pub fn type_byte(&self) -> u8 {
        match self {
            Self::Hello(_) => T_HELLO,
            Self::Status(_) => T_STATUS,
            Self::Transaction(_) => T_TRANSACTION,
            Self::Block(_) => T_BLOCK,
            Self::GetBlocks(_) => T_GET_BLOCKS,
        }
    }

    /// The complete frame.
    ///
    /// # Errors
    /// Encoding failures; [`NetError::Frame`] if the payload exceeds its type's maximum.
    pub fn to_frame(&self, limits: &Limits) -> Result<Vec<u8>, NetError> {
        let payload = match self {
            Self::Hello(m) => encode_to_vec(m)?,
            Self::Status(m) => encode_to_vec(m)?,
            Self::Transaction(m) => encode_to_vec(m)?,
            Self::Block(m) => encode_to_vec(m)?,
            Self::GetBlocks(m) => encode_to_vec(m)?,
        };
        let t = self.type_byte();
        let max = limits.max_payload(t).ok_or(NetError::Frame("type"))?;
        if payload.len() > max {
            return Err(NetError::Frame("payload over its type's maximum"));
        }
        let len = payload
            .len()
            .checked_add(1)
            .and_then(|l| u32::try_from(l).ok())
            .ok_or(NetError::Frame("payload over its type's maximum"))?;
        let mut frame = Vec::with_capacity(payload.len().saturating_add(FRAME_HEAD));
        frame.extend_from_slice(&len.to_be_bytes());
        frame.push(t);
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    fn decode_payload(t: u8, payload: &[u8]) -> Result<Self, NetError> {
        Ok(match t {
            T_HELLO => Self::Hello(decode_exact(payload)?),
            T_STATUS => Self::Status(decode_exact(payload)?),
            T_TRANSACTION => Self::Transaction(decode_exact(payload)?),
            T_BLOCK => Self::Block(decode_exact(payload)?),
            T_GET_BLOCKS => Self::GetBlocks(decode_exact(payload)?),
            _ => return Err(NetError::Frame("unknown message type")),
        })
    }
}

/// Incremental frame decoder for one connection's plaintext.
#[derive(Debug)]
pub struct FrameReader {
    buf: Vec<u8>,
    start: usize,
    limits: Limits,
}

impl FrameReader {
    /// An empty reader.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            buf: Vec::new(),
            start: 0,
            limits,
        }
    }

    /// Append received plaintext.
    pub fn extend(&mut self, bytes: &[u8]) {
        if self.start > 0 && self.start >= self.buf.len() / 2 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes received but not yet consumed by [`Self::next_message`].
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len().saturating_sub(self.start)
    }

    /// The next complete message, `None` if more bytes are needed.
    ///
    /// An unknown type, an empty frame or a length over the type's maximum is an error as soon
    /// as the 5-byte head is available, so a peer cannot make the reader buffer more than one
    /// frame's maximum plus one read.
    ///
    /// # Errors
    /// [`NetError::Frame`]; [`NetError::Codec`] for a payload that does not decode.
    pub fn next_message(&mut self) -> Result<Option<Message>, NetError> {
        Ok(self.next_frame()?.map(|(m, _)| m))
    }

    /// As [`Self::next_message`], with the frame's length in bytes (head included).
    ///
    /// # Errors
    /// As [`Self::next_message`].
    pub fn next_frame(&mut self) -> Result<Option<(Message, usize)>, NetError> {
        let avail = self.buf.get(self.start..).unwrap_or_default();
        let Some((head, rest)) = avail.split_first_chunk::<FRAME_HEAD>() else {
            return Ok(None);
        };
        let [l0, l1, l2, l3, t] = *head;
        let len = usize::try_from(u32::from_be_bytes([l0, l1, l2, l3]))
            .map_err(|_| NetError::Frame("length"))?;
        let max = self
            .limits
            .max_payload(t)
            .ok_or(NetError::Frame("unknown message type"))?;
        let plen = len.checked_sub(1).ok_or(NetError::Frame("empty frame"))?;
        if plen > max {
            return Err(NetError::Frame("payload over its type's maximum"));
        }
        let Some(payload) = rest.get(..plen) else {
            return Ok(None);
        };
        let msg = Message::decode_payload(t, payload)?;
        let frame = FRAME_HEAD.saturating_add(plen);
        self.start = self.start.saturating_add(frame);
        Ok(Some((msg, frame)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const L: Limits = Limits {
        block_payload: 1_000,
    };

    fn status_frame() -> Vec<u8> {
        Message::Status(Status {
            height: 9,
            tip: Hash32([3; 32]),
        })
        .to_frame(&L)
        .unwrap()
    }

    #[test]
    fn frames_round_trip_when_delivered_byte_by_byte() {
        let one = status_frame();
        let two = Message::GetBlocks(GetBlocks { from: 5, count: 16 })
            .to_frame(&L)
            .unwrap();
        assert_eq!(one.len(), FRAME_HEAD + STATUS_BYTES);
        let mut r = FrameReader::new(L);
        let mut got = Vec::new();
        for b in one.iter().chain(&two) {
            r.extend(&[*b]);
            while let Some(m) = r.next_message().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got.len(), 2);
        assert!(matches!(
            got[1],
            Message::GetBlocks(GetBlocks { from: 5, count: 16 })
        ));
        assert_eq!(r.buffered(), 0);
    }

    #[test]
    fn bad_heads_fail_before_the_payload_arrives() {
        let head = |len: u32, t: u8| {
            let mut v = len.to_be_bytes().to_vec();
            v.push(t);
            v
        };
        let err = |bytes: Vec<u8>| {
            let mut r = FrameReader::new(L);
            r.extend(&bytes);
            r.next_message().unwrap_err()
        };
        assert!(matches!(
            err(head(41, 9)),
            NetError::Frame("unknown message type")
        ));
        assert!(matches!(
            err(head(0, T_STATUS)),
            NetError::Frame("empty frame")
        ));
        // one byte over each type's maximum, with no payload sent yet
        assert!(matches!(err(head(42, T_STATUS)), NetError::Frame(_)));
        assert!(matches!(err(head(1_002, T_BLOCK)), NetError::Frame(_)));
        assert!(matches!(err(head(u32::MAX, T_HELLO)), NetError::Frame(_)));
        // a well-formed head waits for its payload
        let mut r = FrameReader::new(L);
        r.extend(&head(1_001, T_BLOCK));
        assert!(r.next_message().unwrap().is_none());
    }

    #[test]
    fn payloads_must_decode_exactly() {
        // a Status frame one byte short of its payload, padded to the right length
        let mut f = status_frame();
        f[3] = 40; // length 40: 39 payload bytes
        f.pop();
        let mut r = FrameReader::new(L);
        r.extend(&f);
        assert!(matches!(r.next_message(), Err(NetError::Codec(_))));
        // GetBlocks counts outside 1..=16
        for count in [0u16, 17] {
            let mut f = vec![0, 0, 0, 11, T_GET_BLOCKS];
            f.extend_from_slice(&5u64.to_be_bytes());
            f.extend_from_slice(&count.to_be_bytes());
            let mut r = FrameReader::new(L);
            r.extend(&f);
            assert!(matches!(r.next_message(), Err(NetError::Codec(_))));
        }
        assert!(
            GetBlocks { from: 1, count: 0 }
                .encode(&mut Writer::new())
                .is_err()
        );
    }

    #[test]
    fn oversized_messages_are_not_framed() {
        let small = Limits::new(200);
        let block = Block {
            header: qorion_block::BlockHeader {
                version: 1,
                chain_id: qorion_primitives::ChainId(1),
                height: qorion_primitives::Height(1),
                parent: Hash32([0; 32]),
                tx_count: 0,
                tx_root: Hash32([0; 32]),
                state_root: Hash32([0; 32]),
            },
            txs: vec![],
        };
        let seal = SignatureEnvelope::new(
            qorion_crypto::SignaturePolicy::Ed25519,
            vec![
                qorion_crypto::Signature::from_raw(
                    qorion_crypto::AlgorithmId::Ed25519,
                    vec![0; 64],
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let tiny = Limits { block_payload: 100 };
        let msg = Message::Block(SealedBlock { block, seal });
        assert!(msg.to_frame(&small).is_ok());
        assert!(matches!(msg.to_frame(&tiny), Err(NetError::Frame(_))));
    }
}
