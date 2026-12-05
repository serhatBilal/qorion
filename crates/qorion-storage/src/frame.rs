//! Record framing:
//!
//! ```text
//! record = magic:[4] | len:u32 | header_check:[4] | payload | check:[32]
//! header_check = first 4 bytes of H(StorageRecord, "header" || magic || len)
//! check        = H(StorageRecord, magic || len || header_check || payload)
//! ```
//!
//! The header check lets recovery trust a record's length before reading it: a bit flip in a
//! length field in the middle of the log is reported as corruption instead of being mistaken
//! for a record that runs past the end of the file (which would cut off every later block).

use qorion_codec::CodecError;
use qorion_hashing::{Domain, hash};

pub(crate) const MAGIC_GENESIS: [u8; 4] = *b"QGEN";
/// Version 2 of the block record (block and certificate). Version 1 (`QBLK`, block only) is
/// not read: a log written by an earlier build is reported as corrupt, not misread.
pub(crate) const MAGIC_BLOCK: [u8; 4] = *b"QBK2";
pub(crate) const MAGIC_SNAPSHOT: [u8; 4] = *b"QSNP";
const HEADER: usize = 12;
const CHECK: usize = 32;
/// Bytes a record adds to its payload.
pub(crate) const OVERHEAD: usize = HEADER + CHECK;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FrameError {
    /// The bytes end inside a record whose header is valid, or inside the header itself.
    Incomplete,
    /// The header (magic or header check) is wrong: the length cannot be trusted.
    BadHeader,
    /// A complete record of `record_len` bytes whose check fails.
    Bad { record_len: usize },
}

fn header_check(magic: &[u8], len: &[u8]) -> [u8; 4] {
    let h = hash(Domain::StorageRecord, &[b"header", magic, len]);
    let mut out = [0u8; 4];
    out.copy_from_slice(h.as_bytes().get(..4).unwrap_or(&[0; 4]));
    out
}

pub(crate) struct Frame;

impl Frame {
    pub(crate) fn encode(magic: [u8; 4], payload: &[u8]) -> Result<Vec<u8>, CodecError> {
        let len = u32::try_from(payload.len())
            .map_err(|_| CodecError::InvalidValue("record too large"))?
            .to_be_bytes();
        let mut out = Vec::with_capacity(payload.len().saturating_add(OVERHEAD));
        out.extend_from_slice(&magic);
        out.extend_from_slice(&len);
        out.extend_from_slice(&header_check(&magic, &len));
        out.extend_from_slice(payload);
        let check = hash(Domain::StorageRecord, &[&out]);
        out.extend_from_slice(check.as_bytes());
        Ok(out)
    }

    /// Decode the record at the start of `bytes`: `(payload, record length)`.
    pub(crate) fn decode(magic: [u8; 4], bytes: &[u8]) -> Result<(&[u8], usize), FrameError> {
        let header = bytes.get(..HEADER).ok_or(FrameError::Incomplete)?;
        let (m, rest) = header.split_at(4);
        let (len_be, hc) = rest.split_at(4);
        if m != magic || hc != header_check(m, len_be) {
            return Err(FrameError::BadHeader);
        }
        let mut len = [0u8; 4];
        len.copy_from_slice(len_be);
        let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| FrameError::BadHeader)?;
        let body_end = HEADER.checked_add(len).ok_or(FrameError::BadHeader)?;
        let record_len = body_end.checked_add(CHECK).ok_or(FrameError::BadHeader)?;
        let record = bytes.get(..record_len).ok_or(FrameError::Incomplete)?;
        let (covered, check) = record.split_at(body_end);
        if hash(Domain::StorageRecord, &[covered])
            .as_bytes()
            .as_slice()
            != check
        {
            return Err(FrameError::Bad { record_len });
        }
        Ok((covered.get(HEADER..).unwrap_or_default(), record_len))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn round_trip_and_every_failure_kind() {
        let rec = Frame::encode(MAGIC_BLOCK, b"payload").unwrap();
        assert_eq!(rec.len(), 7 + OVERHEAD);
        assert_eq!(
            Frame::decode(MAGIC_BLOCK, &rec).unwrap(),
            (&b"payload"[..], rec.len())
        );
        // every proper prefix is incomplete, except that a damaged header never is
        for cut in 0..rec.len() {
            assert_eq!(
                Frame::decode(MAGIC_BLOCK, &rec[..cut]),
                Err(FrameError::Incomplete)
            );
        }
        // every single-bit flip is detected; in the header it is a bad header
        for i in 0..rec.len() {
            let mut m = rec.clone();
            m[i] ^= 0x10;
            let e = Frame::decode(MAGIC_BLOCK, &m).unwrap_err();
            if i < HEADER {
                assert_eq!(e, FrameError::BadHeader, "byte {i}");
            } else {
                assert_eq!(
                    e,
                    FrameError::Bad {
                        record_len: rec.len()
                    },
                    "byte {i}"
                );
            }
        }
        assert_eq!(
            Frame::decode(MAGIC_SNAPSHOT, &rec),
            Err(FrameError::BadHeader)
        );
    }
}
