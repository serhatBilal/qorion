//! Basic protocol types (`docs/protocol/transaction.md` §2). All are fixed-width integers or
//! byte arrays with the canonical encoding of `qorion-codec`; no floating point anywhere.

use qorion_codec::{CodecError, Decode, Encode, Reader, Writer};
use qorion_crypto::PolicyPublicKey;

macro_rules! newtype {
    ($(#[$m:meta])* $name:ident($t:ty)) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
        pub struct $name(pub $t);

        impl Encode for $name {
            fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
                self.0.encode(w)
            }
        }

        impl Decode for $name {
            fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
                Ok(Self(<$t>::decode(r)?))
            }
        }
    };
}

newtype!(
    /// Identifies one chain (network). Part of every signed transaction, so a transaction
    /// signed for one chain is invalid on every other.
    ChainId(u64)
);
newtype!(
    /// Per-account transaction sequence number. A transaction is valid only with the
    /// sender's next nonce (strictly sequential, no gaps).
    Nonce(u64)
);
newtype!(
    /// Block height.
    Height(u64)
);
newtype!(
    /// An integer amount of the chain's unit of account. No economic meaning is defined at
    /// this stage (no token); arithmetic is checked, never wrapping or saturating.
    Amount(u128)
);

impl Nonce {
    /// The following nonce, or `None` at `u64::MAX` (the account can sign no further
    /// transactions; wrapping would permit replay).
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl Amount {
    /// `self + rhs`, or `None` on overflow.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// `self - rhs`, or `None` if `rhs > self`.
    #[must_use]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// An account's identity: the key commitment of its policy public key,
///
/// ```text
/// AccountId = SHA3-256("QORION/key-commitment/v1\0" || PolicyPublicKey encoding)
/// ```
///
/// (`qorion-crypto`, RFC-0001). It binds the signature policy and every component public key,
/// so two accounts with the same Ed25519 key but different policies (e.g. Ed25519 alone and
/// the hybrid) are different accounts. Changing an account's key or policy changes its
/// identity; key rotation is an open M2 question (RFC-0002 §7).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct AccountId(pub [u8; 32]);

impl AccountId {
    /// The account controlled by `pk`.
    #[must_use]
    pub fn of(pk: &PolicyPublicKey) -> Self {
        Self(*pk.commitment())
    }
}

impl core::fmt::Debug for AccountId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountId(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl Encode for AccountId {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.0.encode(w)
    }
}

impl Decode for AccountId {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self(r.array()?))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use qorion_codec::{decode_exact, encode_to_vec};

    #[test]
    fn fixed_width_encodings() {
        assert_eq!(
            encode_to_vec(&ChainId(1)).unwrap(),
            [0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(encode_to_vec(&Amount(1)).unwrap().len(), 16);
        assert_eq!(encode_to_vec(&AccountId([7; 32])).unwrap(), [7; 32]);
        assert_eq!(
            decode_exact::<Nonce>(&[0, 0, 0, 0, 0, 0, 1, 0]).unwrap(),
            Nonce(256)
        );
    }

    #[test]
    fn checked_arithmetic() {
        assert_eq!(Nonce(u64::MAX).next(), None);
        assert_eq!(Nonce(1).next(), Some(Nonce(2)));
        assert_eq!(Amount(u128::MAX).checked_add(Amount(1)), None);
        assert_eq!(Amount(1).checked_sub(Amount(2)), None);
        assert_eq!(Amount(3).checked_sub(Amount(2)), Some(Amount(1)));
    }
}
