//! Canonical binary encoding for QORION consensus objects (ADR-0010,
//! `docs/protocol/codec.md`).
//!
//! Rules, which make every value's encoding unique:
//!
//! * integers: fixed width, unsigned, big-endian; no variable-length integers;
//! * `bool`: one byte, `0x00` or `0x01`; any other byte is rejected;
//! * byte strings and sequences: `u32` big-endian length/count, then the content; every field
//!   has a maximum, checked **before** anything is allocated;
//! * `Option<T>`: `0x00`, or `0x01` followed by `T`;
//! * enumerations: an explicit tag (`u8` or `u16`) then the variant's fields; unknown tags are
//!   rejected;
//! * structures: fields in declared order, nothing between them; no padding, no floats, no
//!   maps (use sequences with a stated order);
//! * a top-level decode must consume the whole input ([`decode_exact`]).
//!
//! Decoding is total: every input yields a value or a [`CodecError`], never a panic.

mod error;
mod reader;
mod writer;

pub use error::CodecError;
pub use reader::Reader;
pub use writer::Writer;

/// A type with a canonical encoding.
pub trait Encode {
    /// Append the canonical encoding of `self`.
    ///
    /// # Errors
    /// A length that exceeds its field's bound (the value cannot be represented).
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError>;
}

/// A type that can be decoded from its canonical encoding.
pub trait Decode: Sized {
    /// Read one value; the reader is left after it.
    ///
    /// # Errors
    /// Truncation, an out-of-range value or length, an unknown tag.
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError>;
}

/// Encode a value into a new buffer.
///
/// # Errors
/// As [`Encode::encode`].
pub fn encode_to_vec<T: Encode + ?Sized>(v: &T) -> Result<Vec<u8>, CodecError> {
    let mut w = Writer::new();
    v.encode(&mut w)?;
    Ok(w.finish())
}

/// Decode a value that must occupy all of `bytes`.
///
/// # Errors
/// As [`Decode::decode`], and [`CodecError::TrailingBytes`].
pub fn decode_exact<T: Decode>(bytes: &[u8]) -> Result<T, CodecError> {
    let mut r = Reader::new(bytes);
    let v = T::decode(&mut r)?;
    r.finish()?;
    Ok(v)
}

macro_rules! int {
    ($($t:ty => $w:ident),*) => {$(
        impl Encode for $t {
            fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
                w.$w(*self);
                Ok(())
            }
        }
        impl Decode for $t {
            fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
                r.$w()
            }
        }
    )*};
}
int!(u8 => u8, u16 => u16, u32 => u32, u64 => u64, u128 => u128);

impl Encode for bool {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.u8(u8::from(*self));
        Ok(())
    }
}

impl Decode for bool {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError::InvalidValue("bool")),
        }
    }
}

impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.raw(self);
        Ok(())
    }
}

impl<const N: usize> Decode for [u8; N] {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        r.array()
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        match self {
            None => {
                w.u8(0);
                Ok(())
            }
            Some(v) => {
                w.u8(1);
                v.encode(w)
            }
        }
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(r)?)),
            _ => Err(CodecError::InvalidValue("option tag")),
        }
    }
}

/// A byte string of at most `MAX` bytes, encoded as `u32` length + bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct BoundedBytes<const MAX: usize>(Vec<u8>);

impl<const MAX: usize> BoundedBytes<MAX> {
    /// Wrap `bytes`.
    ///
    /// # Errors
    /// [`CodecError::LengthOutOfBounds`] if longer than `MAX`.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CodecError> {
        if bytes.len() > MAX {
            return Err(CodecError::LengthOutOfBounds {
                max: MAX,
                found: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// The bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Unwrap.
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.0
    }
}

impl<const MAX: usize> Encode for BoundedBytes<MAX> {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.bytes(&self.0, MAX)
    }
}

impl<const MAX: usize> Decode for BoundedBytes<MAX> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self(r.bytes(MAX)?.to_vec()))
    }
}

/// Encode a sequence of at most `max` elements: `u32` count, then each element.
///
/// # Errors
/// [`CodecError::LengthOutOfBounds`]; element encoding errors.
pub fn encode_seq<T: Encode>(w: &mut Writer, items: &[T], max: usize) -> Result<(), CodecError> {
    w.len(items.len(), max)?;
    items.iter().try_for_each(|x| x.encode(w))
}

/// Decode a sequence of at most `max` elements (count checked before allocation; the
/// allocation is further capped by the remaining input, since every element takes ≥ 1 byte
/// unless `T` is zero-sized, which no consensus type is).
///
/// # Errors
/// [`CodecError::LengthOutOfBounds`]; element decoding errors.
pub fn decode_seq<T: Decode>(r: &mut Reader<'_>, max: usize) -> Result<Vec<T>, CodecError> {
    let n = r.len(max)?;
    let mut out = Vec::with_capacity(n.min(r.remaining()));
    for _ in 0..n {
        out.push(T::decode(r)?);
    }
    Ok(out)
}

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;

#[cfg(test)]
mod tests;
