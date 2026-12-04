//! Algorithm identifiers.
//!
//! Identifiers are assigned by QORION (registry: `docs/protocol/algorithm-ids.md`); they are not
//! IANA or OID values. An identifier names an algorithm **and** a parameter set **and** the
//! canonical encoding of its keys and signatures. A change to any of these gets a new identifier;
//! identifiers are never reused.

use crate::error::CryptoError;

/// What an algorithm does. A KEM can never be used where a signature algorithm is required.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlgorithmKind {
    /// Digital signature.
    Signature,
    /// Key encapsulation mechanism.
    Kem,
}

/// A registered QORION algorithm identifier.
///
/// The first byte is the family, the second the parameter set / variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
#[non_exhaustive]
pub enum AlgorithmId {
    /// Ed25519 (RFC 8032, pure), strict verification. Classical baseline; not post-quantum.
    Ed25519 = 0x0101,
    /// ML-DSA-65 (FIPS 204), pure, empty context string, hedged signing.
    MlDsa65 = 0x0202,
    /// SLH-DSA-SHA2-192s (FIPS 205), pure, empty context string, hedged signing.
    SlhDsaSha2_192s = 0x0303,
    /// SLH-DSA-SHA2-192f (FIPS 205), pure, empty context string, hedged signing.
    SlhDsaSha2_192f = 0x0304,
    /// ML-KEM-768 (FIPS 203). Key establishment only: never a signature algorithm.
    MlKem768 = 0x1102,
}

/// Fixed sizes, in bytes, of an algorithm's canonical encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizes {
    /// Public key (signature verification key or KEM encapsulation key).
    pub public_key: usize,
    /// Secret key in the QORION canonical form (see [`AlgorithmId::secret_key_form`]).
    pub secret_key: usize,
    /// Signature (signature algorithms) or ciphertext (KEMs).
    pub output: usize,
}

impl AlgorithmId {
    /// All registered identifiers.
    pub const ALL: [AlgorithmId; 5] = [
        AlgorithmId::Ed25519,
        AlgorithmId::MlDsa65,
        AlgorithmId::SlhDsaSha2_192s,
        AlgorithmId::SlhDsaSha2_192f,
        AlgorithmId::MlKem768,
    ];

    /// The wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Parse a wire value; unknown values are rejected, never mapped to a default.
    ///
    /// # Errors
    /// [`CryptoError::UnknownAlgorithm`] for an unregistered value.
    pub const fn from_u16(v: u16) -> Result<Self, CryptoError> {
        match v {
            0x0101 => Ok(AlgorithmId::Ed25519),
            0x0202 => Ok(AlgorithmId::MlDsa65),
            0x0303 => Ok(AlgorithmId::SlhDsaSha2_192s),
            0x0304 => Ok(AlgorithmId::SlhDsaSha2_192f),
            0x1102 => Ok(AlgorithmId::MlKem768),
            other => Err(CryptoError::UnknownAlgorithm(other)),
        }
    }

    /// Signature or KEM.
    #[must_use]
    pub const fn kind(self) -> AlgorithmKind {
        match self {
            AlgorithmId::MlKem768 => AlgorithmKind::Kem,
            _ => AlgorithmKind::Signature,
        }
    }

    /// Human-readable name (stable; used in reports and logs).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            AlgorithmId::Ed25519 => "Ed25519",
            AlgorithmId::MlDsa65 => "ML-DSA-65",
            AlgorithmId::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            AlgorithmId::SlhDsaSha2_192f => "SLH-DSA-SHA2-192f",
            AlgorithmId::MlKem768 => "ML-KEM-768",
        }
    }

    /// Whether the algorithm is designed to resist known quantum attacks (a design property of
    /// the standardised algorithm, not a guarantee about any implementation).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        !matches!(self, AlgorithmId::Ed25519)
    }

    /// NIST security category claimed by the standard (Ed25519: none; roughly 128-bit classical).
    #[must_use]
    pub const fn nist_category(self) -> Option<u8> {
        match self {
            AlgorithmId::Ed25519 => None,
            AlgorithmId::MlDsa65
            | AlgorithmId::SlhDsaSha2_192s
            | AlgorithmId::SlhDsaSha2_192f
            | AlgorithmId::MlKem768 => Some(3),
        }
    }

    /// Canonical encoding sizes (from RFC 8032, FIPS 203, FIPS 204, FIPS 205).
    #[must_use]
    pub const fn sizes(self) -> Sizes {
        match self {
            AlgorithmId::Ed25519 => Sizes {
                public_key: 32,
                secret_key: 32,
                output: 64,
            },
            AlgorithmId::MlDsa65 => Sizes {
                public_key: 1952,
                secret_key: 32,
                output: 3309,
            },
            AlgorithmId::SlhDsaSha2_192s => Sizes {
                public_key: 48,
                secret_key: 96,
                output: 16224,
            },
            AlgorithmId::SlhDsaSha2_192f => Sizes {
                public_key: 48,
                secret_key: 96,
                output: 35664,
            },
            AlgorithmId::MlKem768 => Sizes {
                public_key: 1184,
                secret_key: 64,
                output: 1088,
            },
        }
    }

    /// The canonical secret-key form.
    #[must_use]
    pub const fn secret_key_form(self) -> &'static str {
        match self {
            AlgorithmId::Ed25519 => "32-byte RFC 8032 private key (seed)",
            AlgorithmId::MlDsa65 => "32-byte FIPS 204 seed xi (KeyGen_internal input)",
            AlgorithmId::SlhDsaSha2_192s | AlgorithmId::SlhDsaSha2_192f => {
                "FIPS 205 secret key SK.seed || SK.prf || PK.seed || PK.root"
            }
            AlgorithmId::MlKem768 => "64-byte FIPS 203 seed d || z",
        }
    }

    /// Return `self` if it has the required kind.
    ///
    /// # Errors
    /// [`CryptoError::WrongAlgorithmKind`] otherwise.
    pub const fn require(self, kind: AlgorithmKind) -> Result<Self, CryptoError> {
        match (self.kind(), kind) {
            (AlgorithmKind::Signature, AlgorithmKind::Signature)
            | (AlgorithmKind::Kem, AlgorithmKind::Kem) => Ok(self),
            _ => Err(CryptoError::WrongAlgorithmKind {
                algorithm: self,
                expected: kind,
            }),
        }
    }
}

impl core::fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_values_round_trip_and_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for a in AlgorithmId::ALL {
            assert!(seen.insert(a.to_u16()));
            assert_eq!(AlgorithmId::from_u16(a.to_u16()), Ok(a));
        }
    }

    #[test]
    fn unknown_values_are_rejected() {
        for v in [0u16, 0x0100, 0x0201, 0xffff] {
            assert_eq!(
                AlgorithmId::from_u16(v),
                Err(CryptoError::UnknownAlgorithm(v))
            );
        }
    }

    #[test]
    fn kem_is_never_a_signature_algorithm() {
        assert!(
            AlgorithmId::MlKem768
                .require(AlgorithmKind::Signature)
                .is_err()
        );
        assert!(AlgorithmId::MlDsa65.require(AlgorithmKind::Kem).is_err());
    }
}
