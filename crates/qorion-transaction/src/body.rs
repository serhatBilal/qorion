//! Transaction types and their canonical encoding.

use qorion_codec::{CodecError, Decode, Encode, Reader, Writer, encode_to_vec};
use qorion_crypto::{PolicyPublicKey, PolicySigner, SignatureEnvelope, SignaturePolicy};
use qorion_hashing::{Domain, Hash32, hash};
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};

use crate::TxError;

/// The transaction format version defined by RFC-0002.
pub const TX_VERSION: u16 = 1;

/// Bound on an encoded [`SignatureEnvelope`] (largest registered policy, SLH-DSA-SHA2-192f:
/// 35 677 bytes; checked by a test against every policy).
pub const MAX_ENVELOPE_BYTES: usize = 40_000;

/// Bound on an encoded [`PolicyPublicKey`] (largest registered policy, the hybrid: 2 005
/// bytes; checked by a test).
pub const MAX_POLICY_PUBLIC_KEY_BYTES: usize = 4_096;

const TAG_TRANSFER: u16 = 0x0001;
const TAG_CREATE_ACCOUNT: u16 = 0x0002;
// 0x0100..=0x01ff reserved for validator transactions (M4).

/// What a transaction does.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Payload {
    /// Move `amount` from the sender to `recipient`.
    Transfer {
        /// Receiving account.
        recipient: AccountId,
        /// Amount moved; must be non-zero.
        amount: Amount,
    },
    /// Register a new account controlled by `public_key` (account id = its key commitment).
    CreateAccount {
        /// The new account's policy public key.
        public_key: PolicyPublicKey,
    },
}

impl Encode for Payload {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        match self {
            Self::Transfer { recipient, amount } => {
                w.u16(TAG_TRANSFER);
                recipient.encode(w)?;
                amount.encode(w)
            }
            Self::CreateAccount { public_key } => {
                w.u16(TAG_CREATE_ACCOUNT);
                let pk = public_key
                    .encode()
                    .map_err(|_| CodecError::InvalidValue("policy public key"))?;
                w.bytes(&pk, MAX_POLICY_PUBLIC_KEY_BYTES)
            }
        }
    }
}

impl Decode for Payload {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.u16()? {
            TAG_TRANSFER => Ok(Self::Transfer {
                recipient: AccountId::decode(r)?,
                amount: Amount::decode(r)?,
            }),
            TAG_CREATE_ACCOUNT => {
                let bytes = r.bytes(MAX_POLICY_PUBLIC_KEY_BYTES)?;
                let public_key = PolicyPublicKey::decode(bytes)
                    .map_err(|_| CodecError::InvalidValue("policy public key"))?;
                Ok(Self::CreateAccount { public_key })
            }
            tag => Err(CodecError::UnknownTag {
                what: "payload",
                tag,
            }),
        }
    }
}

/// The signed part of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionBody {
    /// Format version; [`TX_VERSION`].
    pub version: u16,
    /// Chain the transaction is valid on.
    pub chain_id: ChainId,
    /// Sending account (key commitment of the signing key).
    pub sender: AccountId,
    /// The sender's signature policy.
    pub policy: SignaturePolicy,
    /// The sender's next nonce.
    pub nonce: Nonce,
    /// Last block height at which the transaction may be included.
    pub valid_until: Height,
    /// What the transaction does.
    pub payload: Payload,
}

impl Encode for TransactionBody {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.u16(self.version);
        self.chain_id.encode(w)?;
        self.sender.encode(w)?;
        w.u16(self.policy.to_u16());
        self.nonce.encode(w)?;
        self.valid_until.encode(w)?;
        self.payload.encode(w)
    }
}

impl Decode for TransactionBody {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        if version != TX_VERSION {
            return Err(CodecError::UnknownTag {
                what: "transaction version",
                tag: version,
            });
        }
        let chain_id = ChainId::decode(r)?;
        let sender = AccountId::decode(r)?;
        let p = r.u16()?;
        let policy = SignaturePolicy::from_u16(p).map_err(|_| CodecError::UnknownTag {
            what: "signature policy",
            tag: p,
        })?;
        Ok(Self {
            version,
            chain_id,
            sender,
            policy,
            nonce: Nonce::decode(r)?,
            valid_until: Height::decode(r)?,
            payload: Payload::decode(r)?,
        })
    }
}

impl TransactionBody {
    /// The canonical encoding.
    ///
    /// # Errors
    /// Only if a field cannot be encoded (not possible for values built from decoded or
    /// registered types).
    pub fn to_bytes(&self) -> Result<Vec<u8>, TxError> {
        Ok(encode_to_vec(self)?)
    }

    /// The message passed to the signature policy layer:
    /// `"QORION/tx-signing/v1\0" || encoding`.
    ///
    /// # Errors
    /// As [`Self::to_bytes`].
    pub fn signing_message(&self) -> Result<Vec<u8>, TxError> {
        let mut m = Domain::TxSigning.prefix();
        m.extend_from_slice(&self.to_bytes()?);
        Ok(m)
    }

    /// Transaction id: `H(TxId, encoding)`. Independent of the signature, so re-signing
    /// (ML-DSA and SLH-DSA signing is hedged) does not change it.
    ///
    /// # Errors
    /// As [`Self::to_bytes`].
    pub fn id(&self) -> Result<Hash32, TxError> {
        Ok(hash(Domain::TxId, &[&self.to_bytes()?]))
    }

    /// Sign with `signer`, whose key must be the sender's.
    ///
    /// # Errors
    /// [`TxError::PolicyMismatch`], [`TxError::SenderMismatch`]; signing failures.
    pub fn sign(self, signer: &PolicySigner) -> Result<SignedTransaction, TxError> {
        let pk = signer.public_key();
        if pk.policy() != self.policy {
            return Err(TxError::PolicyMismatch);
        }
        if AccountId::of(pk) != self.sender {
            return Err(TxError::SenderMismatch);
        }
        let envelope = signer.sign(&self.signing_message()?)?;
        Ok(SignedTransaction {
            body: self,
            envelope,
        })
    }
}

/// A transaction body with its signature envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransaction {
    /// The signed body.
    pub body: TransactionBody,
    /// Signatures under the sender's policy.
    pub envelope: SignatureEnvelope,
}

impl Encode for SignedTransaction {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.body.encode(w)?;
        let env = self
            .envelope
            .encode()
            .map_err(|_| CodecError::InvalidValue("signature envelope"))?;
        w.bytes(&env, MAX_ENVELOPE_BYTES)
    }
}

impl Decode for SignedTransaction {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let body = TransactionBody::decode(r)?;
        let bytes = r.bytes(MAX_ENVELOPE_BYTES)?;
        let envelope = SignatureEnvelope::decode(bytes)
            .map_err(|_| CodecError::InvalidValue("signature envelope"))?;
        Ok(Self { body, envelope })
    }
}

impl SignedTransaction {
    /// The canonical encoding.
    ///
    /// # Errors
    /// As [`TransactionBody::to_bytes`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, TxError> {
        Ok(encode_to_vec(self)?)
    }

    /// Decode a complete signed transaction (canonical encoding only).
    ///
    /// # Errors
    /// [`TxError::Codec`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TxError> {
        Ok(qorion_codec::decode_exact(bytes)?)
    }

    /// Merkle leaf hash of the full signed encoding (used for the block's transaction root).
    ///
    /// # Errors
    /// As [`Self::to_bytes`].
    pub fn leaf_hash(&self) -> Result<Hash32, TxError> {
        Ok(qorion_merkle::leaf_hash(&self.to_bytes()?))
    }
}
