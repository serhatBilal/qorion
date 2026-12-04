//! Codec errors.

/// Every way decoding (or, for out-of-bound lengths, encoding) can fail.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecError {
    /// The input ended inside a value.
    Truncated,
    /// Input remains after a complete top-level value.
    TrailingBytes,
    /// A length or count above its field's maximum.
    LengthOutOfBounds {
        /// The field's maximum.
        max: usize,
        /// The length found.
        found: usize,
    },
    /// A value outside its type's domain (e.g. a `bool` byte other than 0 or 1).
    InvalidValue(&'static str),
    /// An enumeration tag that is not defined.
    UnknownTag {
        /// The enumeration.
        what: &'static str,
        /// The tag read.
        tag: u16,
    },
}

impl core::fmt::Display for CodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::TrailingBytes => f.write_str("trailing bytes after value"),
            Self::LengthOutOfBounds { max, found } => {
                write!(f, "length {found} exceeds maximum {max}")
            }
            Self::InvalidValue(what) => write!(f, "invalid value for {what}"),
            Self::UnknownTag { what, tag } => write!(f, "unknown {what} tag {tag:#06x}"),
        }
    }
}

impl std::error::Error for CodecError {}
