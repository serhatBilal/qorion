//! Append-only writer.

use crate::CodecError;

/// Append-only byte writer producing canonical encodings.
#[derive(Default, Debug)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Append a big-endian `u16`.
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Append a big-endian `u32`.
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Append a big-endian `u64`.
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Append a big-endian `u128`.
    pub fn u128(&mut self, v: u128) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Append bytes without a length prefix (fixed-size fields).
    pub fn raw(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    /// Append a `u32` length or count, at most `max`.
    ///
    /// # Errors
    /// [`CodecError::LengthOutOfBounds`] above `max` or above `u32::MAX`.
    pub fn len(&mut self, n: usize, max: usize) -> Result<(), CodecError> {
        let v = u32::try_from(n)
            .ok()
            .filter(|_| n <= max)
            .ok_or(CodecError::LengthOutOfBounds { max, found: n })?;
        self.u32(v);
        Ok(())
    }

    /// Append a `u32` length followed by the bytes; at most `max` bytes.
    ///
    /// # Errors
    /// [`CodecError::LengthOutOfBounds`].
    pub fn bytes(&mut self, v: &[u8], max: usize) -> Result<(), CodecError> {
        self.len(v.len(), max)?;
        self.raw(v);
        Ok(())
    }

    /// Bytes written so far.
    #[must_use]
    pub fn len_written(&self) -> usize {
        self.buf.len()
    }

    /// The encoding.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}
