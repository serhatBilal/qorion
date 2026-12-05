use qorion_codec::CodecError;
use qorion_crypto::CryptoError;

/// Why a network operation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum NetError {
    /// Socket failure (including timeouts).
    Io {
        /// The kind.
        kind: std::io::ErrorKind,
        /// The message.
        message: String,
    },
    /// TLS failure (handshake, record layer, alert).
    Tls(rustls::Error),
    /// A payload does not decode canonically, or a value does not encode.
    Codec(CodecError),
    /// Signing failed.
    Crypto(CryptoError),
    /// A frame violates RFC-0005 §4 (unknown type, over its maximum, empty).
    Frame(&'static str),
    /// Peer authentication failed (RFC-0005 §3).
    Auth(&'static str),
    /// A sealed block's seal does not verify (RFC-0005 §5).
    Seal,
    /// The network file is invalid.
    Config(String),
    /// The peer closed the connection.
    Closed,
}

impl From<std::io::Error> for NetError {
    fn from(e: std::io::Error) -> Self {
        Self::Io {
            kind: e.kind(),
            message: e.to_string(),
        }
    }
}

impl From<rustls::Error> for NetError {
    fn from(e: rustls::Error) -> Self {
        Self::Tls(e)
    }
}

impl From<CodecError> for NetError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl From<CryptoError> for NetError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl core::fmt::Display for NetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io { message, .. } => write!(f, "i/o: {message}"),
            Self::Tls(e) => write!(f, "tls: {e}"),
            Self::Codec(e) => write!(f, "codec: {e}"),
            Self::Crypto(e) => write!(f, "crypto: {e}"),
            Self::Frame(m) => write!(f, "frame: {m}"),
            Self::Auth(m) => write!(f, "peer authentication: {m}"),
            Self::Seal => write!(f, "block seal does not verify"),
            Self::Config(m) => write!(f, "network file: {m}"),
            Self::Closed => write!(f, "connection closed"),
        }
    }
}

impl std::error::Error for NetError {}
