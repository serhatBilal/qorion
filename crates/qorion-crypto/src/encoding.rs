//! Canonical binary encoding of cryptographic objects (ADR-0005, `docs/protocol/encoding.md`).
//!
//! Every object is encoded as
//!
//! ```text
//! version:u8 = 1 | tag:u8 | algorithm:u16 BE | length:u32 BE | bytes[length]
//! ```
//!
//! The encoding is canonical: each value has exactly one encoding. Decoding rejects an unknown
//! version, a wrong tag, an unregistered algorithm, an algorithm of the wrong kind, a length that
//! differs from the algorithm's fixed size, truncation and trailing bytes. Integers are
//! big-endian. There is no optional field, no padding and no alternative form.

use crate::error::CryptoError;

/// The only encoding version defined so far.
pub const ENCODING_VERSION: u8 = 1;

/// Object type tags. A tag prevents one kind of object from being decoded as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Tag {
    /// [`crate::PublicKey`].
    PublicKey = 1,
    /// [`crate::SecretKey`].
    SecretKey = 2,
    /// [`crate::Signature`].
    Signature = 3,
    /// [`crate::Ciphertext`].
    Ciphertext = 4,
    /// [`crate::SignatureEnvelope`].
    SignatureEnvelope = 5,
    /// [`crate::PolicyPublicKey`].
    PolicyPublicKey = 6,
}

/// Append-only byte writer.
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
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    /// Append a big-endian `u16`.
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Append a big-endian `u32`.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Append a big-endian `u64`.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Append raw bytes (no length prefix).
    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// Append a `u32` length prefix followed by the bytes.
    ///
    /// # Errors
    /// [`CryptoError::MalformedEncoding`] if the length does not fit in `u32`.
    pub fn bytes32(&mut self, v: &[u8]) -> Result<&mut Self, CryptoError> {
        let len = u32::try_from(v.len()).map_err(|_| CryptoError::MalformedEncoding("too long"))?;
        Ok(self.u32(len).raw(v))
    }

    /// The bytes written.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Bounds-checked reader over a byte slice.
#[derive(Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Read from `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// Take exactly `n` bytes.
    ///
    /// # Errors
    /// [`CryptoError::Truncated`] if fewer remain.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CryptoError> {
        let (head, tail) = self
            .rest
            .split_at_checked(n)
            .ok_or(CryptoError::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Read one byte.
    ///
    /// # Errors
    /// [`CryptoError::Truncated`].
    pub fn u8(&mut self) -> Result<u8, CryptoError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    /// Read a big-endian `u16`.
    ///
    /// # Errors
    /// [`CryptoError::Truncated`].
    pub fn u16(&mut self) -> Result<u16, CryptoError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Read a big-endian `u32`.
    ///
    /// # Errors
    /// [`CryptoError::Truncated`].
    pub fn u32(&mut self) -> Result<u32, CryptoError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Read a `u32` length prefix and that many bytes.
    ///
    /// # Errors
    /// [`CryptoError::Truncated`].
    pub fn bytes32(&mut self) -> Result<&'a [u8], CryptoError> {
        let len = usize::try_from(self.u32()?).map_err(|_| CryptoError::Truncated)?;
        self.take(len)
    }

    /// Require that the whole input was consumed.
    ///
    /// # Errors
    /// [`CryptoError::TrailingBytes`].
    pub fn finish(self) -> Result<(), CryptoError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(CryptoError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_is_bounds_checked() {
        let mut r = Reader::new(&[0, 1, 2]);
        assert_eq!(r.u16(), Ok(1));
        assert_eq!(r.u16(), Err(CryptoError::Truncated));
        let mut r = Reader::new(&[0, 0, 0, 9, 1]);
        assert_eq!(r.bytes32(), Err(CryptoError::Truncated));
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.finish(), Err(CryptoError::TrailingBytes));
    }
}
