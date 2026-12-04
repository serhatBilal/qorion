//! Typed key, signature and KEM containers.
//!
//! Each container holds an [`AlgorithmId`] and bytes whose length the constructor checks against
//! the algorithm's fixed size. Whether the bytes are a *valid* key for the algorithm (e.g. a point
//! on the curve) is checked by the provider when the key is used
//! ([`crate::SignatureProvider::validate_public_key`]).
//!
//! [`SecretKey`] and [`SharedSecret`] are zeroized on drop, are not `Clone`, and their `Debug`
//! output never contains the bytes.

use zeroize::Zeroizing;

use crate::algorithm::{AlgorithmId, AlgorithmKind};
use crate::encoding::{ENCODING_VERSION, Reader, Tag, Writer};
use crate::error::CryptoError;

fn check_len(what: &'static str, expected: usize, found: usize) -> Result<(), CryptoError> {
    if expected == found {
        Ok(())
    } else {
        Err(CryptoError::InvalidLength {
            what,
            expected,
            found,
        })
    }
}

fn encode_object(tag: Tag, alg: AlgorithmId, bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut w = Writer::new();
    w.u8(ENCODING_VERSION)
        .u8(tag as u8)
        .u16(alg.to_u16())
        .bytes32(bytes)?;
    Ok(w.finish())
}

/// Decode the common object header and body; the caller checks kind and length.
fn decode_object(tag: Tag, reader: &mut Reader<'_>) -> Result<(AlgorithmId, Vec<u8>), CryptoError> {
    let version = reader.u8()?;
    if version != ENCODING_VERSION {
        return Err(CryptoError::UnsupportedEncodingVersion(version));
    }
    if reader.u8()? != tag as u8 {
        return Err(CryptoError::MalformedEncoding("unexpected object tag"));
    }
    let alg = AlgorithmId::from_u16(reader.u16()?)?;
    let body = reader.bytes32()?.to_vec();
    Ok((alg, body))
}

macro_rules! public_object {
    ($(#[$doc:meta])* $name:ident, $tag:expr, $what:literal, $kind:expr, $size:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name {
            algorithm: AlgorithmId,
            bytes: Vec<u8>,
        }

        impl $name {
            /// Wrap raw bytes, checking the algorithm kind and the length.
            ///
            /// # Errors
            /// [`CryptoError::WrongAlgorithmKind`] or [`CryptoError::InvalidLength`].
            pub fn from_raw(algorithm: AlgorithmId, bytes: Vec<u8>) -> Result<Self, CryptoError> {
                let kind: Option<AlgorithmKind> = $kind;
                if let Some(kind) = kind {
                    algorithm.require(kind)?;
                }
                check_len($what, algorithm.sizes().$size, bytes.len())?;
                Ok(Self { algorithm, bytes })
            }

            /// The algorithm.
            #[must_use]
            pub fn algorithm(&self) -> AlgorithmId {
                self.algorithm
            }

            /// The raw bytes (the algorithm's standard encoding).
            #[must_use]
            pub fn as_bytes(&self) -> &[u8] {
                &self.bytes
            }

            /// Canonical QORION encoding (see [`crate::encoding`]).
            ///
            /// # Errors
            /// Only if the object exceeds `u32::MAX` bytes, which construction prevents.
            pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
                encode_object($tag, self.algorithm, &self.bytes)
            }

            /// Decode the canonical encoding; rejects trailing bytes.
            ///
            /// # Errors
            /// Any structural problem (see [`crate::encoding`]).
            pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
                let mut r = Reader::new(bytes);
                let v = Self::read(&mut r)?;
                r.finish()?;
                Ok(v)
            }

            /// Decode from a reader (used inside larger encodings).
            ///
            /// # Errors
            /// Any structural problem (see [`crate::encoding`]).
            pub fn read(r: &mut Reader<'_>) -> Result<Self, CryptoError> {
                let (alg, body) = decode_object($tag, r)?;
                Self::from_raw(alg, body)
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}({}, {} bytes)", stringify!($name), self.algorithm, self.bytes.len())
            }
        }
    };
}

public_object!(
    /// A signature verification key or a KEM encapsulation key.
    PublicKey, Tag::PublicKey, "public key", None, public_key
);
public_object!(
    /// A digital signature.
    Signature, Tag::Signature, "signature", Some(AlgorithmKind::Signature), output
);
public_object!(
    /// A KEM ciphertext.
    Ciphertext, Tag::Ciphertext, "ciphertext", Some(AlgorithmKind::Kem), output
);

/// A secret key in the algorithm's QORION canonical secret form
/// ([`AlgorithmId::secret_key_form`]). Zeroized on drop; never printed.
pub struct SecretKey {
    algorithm: AlgorithmId,
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretKey {
    /// Wrap secret bytes, checking the length. The input vector is moved, not copied.
    ///
    /// # Errors
    /// [`CryptoError::InvalidLength`].
    pub fn from_raw(
        algorithm: AlgorithmId,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Self, CryptoError> {
        check_len("secret key", algorithm.sizes().secret_key, bytes.len())?;
        Ok(Self { algorithm, bytes })
    }

    /// The algorithm.
    #[must_use]
    pub fn algorithm(&self) -> AlgorithmId {
        self.algorithm
    }

    /// The secret bytes. Callers must not log, persist unencrypted or copy them needlessly.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.bytes
    }

    /// Canonical encoding, returned in a zeroizing buffer. Storage encryption is out of scope
    /// for M0 (`docs/security/threat-model.md`).
    ///
    /// # Errors
    /// Only on impossible overflow.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        encode_object(Tag::SecretKey, self.algorithm, &self.bytes).map(Zeroizing::new)
    }

    /// Decode the canonical encoding.
    ///
    /// # Errors
    /// Any structural problem.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader::new(bytes);
        let (alg, body) = decode_object(Tag::SecretKey, &mut r)?;
        let body = Zeroizing::new(body);
        r.finish()?;
        Self::from_raw(alg, body)
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretKey({}, [REDACTED])", self.algorithm)
    }
}

/// A KEM shared secret (32 bytes for ML-KEM). Zeroized on drop; never printed.
pub struct SharedSecret {
    bytes: Zeroizing<Vec<u8>>,
}

impl SharedSecret {
    /// Length of every shared secret defined so far (FIPS 203).
    pub const LEN: usize = 32;

    /// Wrap secret bytes.
    ///
    /// # Errors
    /// [`CryptoError::InvalidLength`].
    pub fn from_raw(bytes: Zeroizing<Vec<u8>>) -> Result<Self, CryptoError> {
        check_len("shared secret", Self::LEN, bytes.len())?;
        Ok(Self { bytes })
    }

    /// The secret bytes.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk() -> PublicKey {
        PublicKey::from_raw(AlgorithmId::Ed25519, vec![7; 32]).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn encoding_round_trips_and_is_exact() -> Result<(), CryptoError> {
        let k = pk();
        let enc = k.encode()?;
        assert_eq!(enc.len(), 1 + 1 + 2 + 4 + 32);
        assert_eq!(PublicKey::decode(&enc)?, k);
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(PublicKey::decode(&long), Err(CryptoError::TrailingBytes));
        assert_eq!(
            PublicKey::decode(&enc[..enc.len() - 1]),
            Err(CryptoError::Truncated)
        );
        Ok(())
    }

    #[test]
    fn decoding_rejects_wrong_version_tag_algorithm_and_length() -> Result<(), CryptoError> {
        let enc = pk().encode()?;
        let mut v = enc.clone();
        v[0] = 2;
        assert_eq!(
            PublicKey::decode(&v),
            Err(CryptoError::UnsupportedEncodingVersion(2))
        );
        // a public key is not a signature
        assert!(matches!(
            Signature::decode(&enc),
            Err(CryptoError::MalformedEncoding(_))
        ));
        let mut v = enc.clone();
        v[2..4].copy_from_slice(&0x9999u16.to_be_bytes());
        assert_eq!(
            PublicKey::decode(&v),
            Err(CryptoError::UnknownAlgorithm(0x9999))
        );
        // declared algorithm ML-DSA-65 with a 32-byte body
        let mut v = enc.clone();
        v[2..4].copy_from_slice(&AlgorithmId::MlDsa65.to_u16().to_be_bytes());
        assert!(matches!(
            PublicKey::decode(&v),
            Err(CryptoError::InvalidLength { .. })
        ));
        Ok(())
    }

    #[test]
    fn kem_algorithms_cannot_carry_signatures() {
        let r = Signature::from_raw(AlgorithmId::MlKem768, vec![0; 1088]);
        assert!(matches!(r, Err(CryptoError::WrongAlgorithmKind { .. })));
    }

    #[test]
    fn secrets_are_not_printed() -> Result<(), CryptoError> {
        let sk = SecretKey::from_raw(AlgorithmId::Ed25519, Zeroizing::new(vec![0xAB; 32]))?;
        let s = format!("{sk:?}");
        assert!(!s.contains("171") && !s.to_lowercase().contains("ab, ab"));
        assert!(s.contains("REDACTED"));
        let enc = sk.encode()?;
        let back = SecretKey::decode(&enc)?;
        assert_eq!(back.expose_secret(), sk.expose_secret());
        Ok(())
    }
}
