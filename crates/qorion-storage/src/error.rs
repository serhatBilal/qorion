//! Storage errors.

use std::path::PathBuf;

use qorion_codec::CodecError;

/// Why a storage operation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum StorageError {
    /// An operating-system I/O error.
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The error kind.
        kind: std::io::ErrorKind,
        /// The error text.
        message: String,
    },
    /// Encoding or decoding failure of a stored object.
    Codec(CodecError),
    /// `create` on a directory that already holds a store.
    AlreadyExists,
    /// `open` on a directory without a store.
    NotFound,
    /// A record or file fails its check in a way that is not a torn tail write.
    Corrupt {
        /// The file.
        file: PathBuf,
        /// Byte offset of the failing record.
        offset: u64,
    },
    /// A block appended out of order.
    WrongHeight {
        /// The next height.
        expected: u64,
        /// The block's height.
        found: u64,
    },
    /// No block at this height.
    NoSuchBlock(u64),
    /// A size that does not fit the format or the platform.
    TooLarge,
}

impl From<CodecError> for StorageError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl core::fmt::Display for StorageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io { path, message, .. } => write!(f, "{}: {message}", path.display()),
            Self::Codec(e) => write!(f, "stored object: {e}"),
            Self::AlreadyExists => f.write_str("the directory already holds a store"),
            Self::NotFound => f.write_str("no store in this directory"),
            Self::Corrupt { file, offset } => {
                write!(f, "{} is corrupt at byte {offset}", file.display())
            }
            Self::WrongHeight { expected, found } => {
                write!(f, "block height {found}, expected {expected}")
            }
            Self::NoSuchBlock(h) => write!(f, "no block at height {h}"),
            Self::TooLarge => f.write_str("size out of range"),
        }
    }
}

impl std::error::Error for StorageError {}
