//! Signature policies, key commitments and domain-separated signing (RFC-0001, ADR-0006).
//!
//! A [`SignaturePolicy`] states which algorithms must sign. Every registered policy requires
//! **all** of its component signatures to verify; there is no OR policy.
//!
//! Each component signs
//!
//! ```text
//! "QORION/sig/v1" 0x00 | policy:u16 | key_commitment[32] | count:u8 | index:u8 | algorithm:u16
//!                      | msg_len:u64 | msg
//! ```
//!
//! * the domain tag separates QORION signatures from any other use of the same keys;
//! * the policy identifier prevents a signature made under one policy from being accepted under
//!   another (downgrade, e.g. stripping the ML-DSA half of a hybrid signature);
//! * the key commitment binds every component to the *whole* composite key, including the other
//!   algorithms' keys and identifiers;
//! * index and algorithm prevent swapping components.
//!
//! `msg` is opaque here. The transaction layer (milestone M1) must put the protocol version,
//! chain ID, nonce, validity window and canonical payload into it (`docs/rfc/RFC-0001`). Replay
//! protection therefore depends on the transaction layer; this module only provides the binding.
//!
//! The hybrid policy is **experimental** and makes no production security claim.

use sha3::{Digest, Sha3_256};

use crate::algorithm::{AlgorithmId, AlgorithmKind};
use crate::encoding::{ENCODING_VERSION, Reader, Tag, Writer};
use crate::error::CryptoError;
use crate::keys::{PublicKey, SecretKey, Signature};
use crate::provider::{PreparedSigner, SignatureProvider, require_signature};

/// Domain tag of component messages.
pub const SIGNATURE_DOMAIN: &[u8] = b"QORION/sig/v1\0";
/// Domain tag of key commitments.
pub const KEY_COMMITMENT_DOMAIN: &[u8] = b"QORION/key-commitment/v1\0";

/// Registered signature policies (`docs/protocol/algorithm-ids.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignaturePolicy {
    /// Ed25519 alone. Classical: **not** quantum-resistant. Baseline and tests only.
    Ed25519 = 0x0001,
    /// ML-DSA-65 alone.
    MlDsa65 = 0x0002,
    /// SLH-DSA-SHA2-192s alone (research candidate).
    SlhDsaSha2_192s = 0x0003,
    /// SLH-DSA-SHA2-192f alone (research candidate).
    SlhDsaSha2_192f = 0x0004,
    /// Ed25519 **and** ML-DSA-65; both must verify. Experimental.
    HybridEd25519MlDsa65 = 0x0101,
}

impl SignaturePolicy {
    /// All registered policies.
    pub const ALL: [SignaturePolicy; 5] = [
        SignaturePolicy::Ed25519,
        SignaturePolicy::MlDsa65,
        SignaturePolicy::SlhDsaSha2_192s,
        SignaturePolicy::SlhDsaSha2_192f,
        SignaturePolicy::HybridEd25519MlDsa65,
    ];

    /// Wire identifier.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Parse a wire identifier; unknown values are rejected.
    ///
    /// # Errors
    /// [`CryptoError::PolicyViolation`].
    pub const fn from_u16(v: u16) -> Result<Self, CryptoError> {
        match v {
            0x0001 => Ok(SignaturePolicy::Ed25519),
            0x0002 => Ok(SignaturePolicy::MlDsa65),
            0x0003 => Ok(SignaturePolicy::SlhDsaSha2_192s),
            0x0004 => Ok(SignaturePolicy::SlhDsaSha2_192f),
            0x0101 => Ok(SignaturePolicy::HybridEd25519MlDsa65),
            _ => Err(CryptoError::PolicyViolation("unknown policy identifier")),
        }
    }

    /// The algorithms that must all sign, in order.
    #[must_use]
    pub const fn components(self) -> &'static [AlgorithmId] {
        match self {
            SignaturePolicy::Ed25519 => &[AlgorithmId::Ed25519],
            SignaturePolicy::MlDsa65 => &[AlgorithmId::MlDsa65],
            SignaturePolicy::SlhDsaSha2_192s => &[AlgorithmId::SlhDsaSha2_192s],
            SignaturePolicy::SlhDsaSha2_192f => &[AlgorithmId::SlhDsaSha2_192f],
            SignaturePolicy::HybridEd25519MlDsa65 => &[AlgorithmId::Ed25519, AlgorithmId::MlDsa65],
        }
    }

    /// Stable name for reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            SignaturePolicy::Ed25519 => "Ed25519",
            SignaturePolicy::MlDsa65 => "ML-DSA-65",
            SignaturePolicy::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            SignaturePolicy::SlhDsaSha2_192f => "SLH-DSA-SHA2-192f",
            SignaturePolicy::HybridEd25519MlDsa65 => "Ed25519+ML-DSA-65",
        }
    }

    /// Experimental policies must not be relied on for security.
    #[must_use]
    pub const fn is_experimental(self) -> bool {
        matches!(self, SignaturePolicy::HybridEd25519MlDsa65)
    }
}

fn component_count(policy: SignaturePolicy) -> u8 {
    // Registered policies have at most two components.
    u8::try_from(policy.components().len()).unwrap_or(u8::MAX)
}

fn check_components(policy: SignaturePolicy, algs: &[AlgorithmId]) -> Result<(), CryptoError> {
    if algs == policy.components() {
        Ok(())
    } else {
        Err(CryptoError::PolicyViolation(
            "components do not match the policy",
        ))
    }
}

/// The public keys of an account under a policy, with their commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPublicKey {
    policy: SignaturePolicy,
    keys: Vec<PublicKey>,
    commitment: [u8; 32],
}

impl PolicyPublicKey {
    /// Combine public keys; their algorithms must equal the policy's components, in order.
    ///
    /// # Errors
    /// [`CryptoError::PolicyViolation`].
    pub fn new(policy: SignaturePolicy, keys: Vec<PublicKey>) -> Result<Self, CryptoError> {
        let algs: Vec<AlgorithmId> = keys.iter().map(PublicKey::algorithm).collect();
        check_components(policy, &algs)?;
        let commitment = Self::compute_commitment(policy, &keys)?;
        Ok(Self {
            policy,
            keys,
            commitment,
        })
    }

    fn compute_commitment(
        policy: SignaturePolicy,
        keys: &[PublicKey],
    ) -> Result<[u8; 32], CryptoError> {
        let mut h = Sha3_256::new();
        h.update(KEY_COMMITMENT_DOMAIN);
        h.update(Self::encode_parts(policy, keys)?);
        Ok(h.finalize().into())
    }

    fn encode_parts(policy: SignaturePolicy, keys: &[PublicKey]) -> Result<Vec<u8>, CryptoError> {
        let mut w = Writer::new();
        w.u8(ENCODING_VERSION)
            .u8(Tag::PolicyPublicKey as u8)
            .u16(policy.to_u16());
        w.u8(component_count(policy));
        for k in keys {
            w.raw(&k.encode()?);
        }
        Ok(w.finish())
    }

    /// The policy.
    #[must_use]
    pub fn policy(&self) -> SignaturePolicy {
        self.policy
    }

    /// The component public keys, in policy order.
    #[must_use]
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// `SHA3-256(KEY_COMMITMENT_DOMAIN || encode())`: the account key commitment. An account
    /// identity derived from it changes if any component key, algorithm or the policy changes.
    #[must_use]
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }

    /// Canonical encoding.
    ///
    /// # Errors
    /// Only on impossible overflow.
    pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        Self::encode_parts(self.policy, &self.keys)
    }

    /// Decode the canonical encoding.
    ///
    /// # Errors
    /// Any structural problem or a policy mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader::new(bytes);
        let (policy, n) = read_header(&mut r, Tag::PolicyPublicKey)?;
        let keys = (0..n)
            .map(|_| PublicKey::read(&mut r))
            .collect::<Result<Vec<_>, _>>()?;
        r.finish()?;
        Self::new(policy, keys)
    }
}

fn read_header(r: &mut Reader<'_>, tag: Tag) -> Result<(SignaturePolicy, u8), CryptoError> {
    let version = r.u8()?;
    if version != ENCODING_VERSION {
        return Err(CryptoError::UnsupportedEncodingVersion(version));
    }
    if r.u8()? != tag as u8 {
        return Err(CryptoError::MalformedEncoding("unexpected object tag"));
    }
    let policy = SignaturePolicy::from_u16(r.u16()?)?;
    let n = r.u8()?;
    if n != component_count(policy) {
        return Err(CryptoError::PolicyViolation(
            "component count does not match the policy",
        ));
    }
    Ok((policy, n))
}

/// The secret keys of an account under a policy. Each component is zeroized on drop.
#[derive(Debug)]
pub struct PolicySecretKey {
    policy: SignaturePolicy,
    keys: Vec<SecretKey>,
}

impl PolicySecretKey {
    /// Combine secret keys; their algorithms must equal the policy's components, in order.
    ///
    /// # Errors
    /// [`CryptoError::PolicyViolation`].
    pub fn new(policy: SignaturePolicy, keys: Vec<SecretKey>) -> Result<Self, CryptoError> {
        let algs: Vec<AlgorithmId> = keys.iter().map(SecretKey::algorithm).collect();
        check_components(policy, &algs)?;
        Ok(Self { policy, keys })
    }

    /// Generate all component keys with `provider`.
    ///
    /// # Errors
    /// Provider failures.
    pub fn generate<P: SignatureProvider + ?Sized>(
        provider: &P,
        policy: SignaturePolicy,
    ) -> Result<(Self, PolicyPublicKey), CryptoError> {
        let mut sks = Vec::with_capacity(policy.components().len());
        let mut pks = Vec::with_capacity(policy.components().len());
        for &alg in policy.components() {
            let (sk, pk) = provider.generate_signing_key(alg)?;
            sks.push(sk);
            pks.push(pk);
        }
        Ok((Self::new(policy, sks)?, PolicyPublicKey::new(policy, pks)?))
    }

    /// The policy.
    #[must_use]
    pub fn policy(&self) -> SignaturePolicy {
        self.policy
    }

    /// The component secret keys.
    #[must_use]
    pub fn keys(&self) -> &[SecretKey] {
        &self.keys
    }
}

/// The signatures of all components of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureEnvelope {
    policy: SignaturePolicy,
    signatures: Vec<Signature>,
}

impl SignatureEnvelope {
    /// Combine signatures; their algorithms must equal the policy's components, in order.
    ///
    /// # Errors
    /// [`CryptoError::PolicyViolation`].
    pub fn new(policy: SignaturePolicy, signatures: Vec<Signature>) -> Result<Self, CryptoError> {
        let algs: Vec<AlgorithmId> = signatures.iter().map(Signature::algorithm).collect();
        check_components(policy, &algs)?;
        Ok(Self { policy, signatures })
    }

    /// The policy the envelope claims.
    #[must_use]
    pub fn policy(&self) -> SignaturePolicy {
        self.policy
    }

    /// The component signatures.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// Canonical encoding.
    ///
    /// # Errors
    /// Only on impossible overflow.
    pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        let mut w = Writer::new();
        w.u8(ENCODING_VERSION)
            .u8(Tag::SignatureEnvelope as u8)
            .u16(self.policy.to_u16());
        w.u8(component_count(self.policy));
        for s in &self.signatures {
            w.raw(&s.encode()?);
        }
        Ok(w.finish())
    }

    /// Decode the canonical encoding.
    ///
    /// # Errors
    /// Any structural problem, an unknown policy, or components that do not match the policy.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader::new(bytes);
        let (policy, n) = read_header(&mut r, Tag::SignatureEnvelope)?;
        let sigs = (0..n)
            .map(|_| Signature::read(&mut r))
            .collect::<Result<Vec<_>, _>>()?;
        r.finish()?;
        Self::new(policy, sigs)
    }
}

/// The exact bytes component `index` signs (see the module documentation).
///
/// # Errors
/// [`CryptoError::PolicyViolation`] if `index` is out of range.
pub fn component_message(
    pk: &PolicyPublicKey,
    index: usize,
    msg: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let alg = *pk
        .policy
        .components()
        .get(index)
        .ok_or(CryptoError::PolicyViolation("component index out of range"))?;
    let idx = u8::try_from(index).map_err(|_| CryptoError::PolicyViolation("index"))?;
    let len = u64::try_from(msg.len()).map_err(|_| CryptoError::MalformedEncoding("too long"))?;
    let mut w = Writer::new();
    w.raw(SIGNATURE_DOMAIN)
        .u16(pk.policy.to_u16())
        .raw(&pk.commitment)
        .u8(component_count(pk.policy))
        .u8(idx)
        .u16(alg.to_u16())
        .u64(len)
        .raw(msg);
    Ok(w.finish())
}

/// Prepared signers for every component of an account's policy.
pub struct PolicySigner {
    pk: PolicyPublicKey,
    signers: Vec<Box<dyn PreparedSigner>>,
}

impl core::fmt::Debug for PolicySigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PolicySigner({}, [REDACTED])", self.pk.policy.name())
    }
}

impl PolicySigner {
    /// Prepare all component keys. Each prepared key's public key must equal the committed
    /// component of `pk`.
    ///
    /// # Errors
    /// Policy mismatch, a secret key that does not belong to `pk` ([`CryptoError::InvalidKey`]),
    /// or provider failures.
    pub fn new<P: SignatureProvider + ?Sized>(
        provider: &P,
        sk: &PolicySecretKey,
        pk: &PolicyPublicKey,
    ) -> Result<Self, CryptoError> {
        if sk.policy != pk.policy {
            return Err(CryptoError::PolicyViolation(
                "secret and public key policies differ",
            ));
        }
        let mut signers = Vec::with_capacity(sk.keys.len());
        for (s, p) in sk.keys.iter().zip(&pk.keys) {
            require_signature(provider, s.algorithm())?;
            let signer = provider.signer(s)?;
            if signer.public_key() != p {
                return Err(CryptoError::InvalidKey);
            }
            signers.push(signer);
        }
        Ok(Self {
            pk: pk.clone(),
            signers,
        })
    }

    /// The account's public keys.
    #[must_use]
    pub fn public_key(&self) -> &PolicyPublicKey {
        &self.pk
    }

    /// Sign `msg`: one domain-separated signature per component.
    ///
    /// # Errors
    /// Provider failures.
    pub fn sign(&self, msg: &[u8]) -> Result<SignatureEnvelope, CryptoError> {
        let mut signatures = Vec::with_capacity(self.signers.len());
        for (index, s) in self.signers.iter().enumerate() {
            signatures.push(s.sign(&component_message(&self.pk, index, msg)?)?);
        }
        SignatureEnvelope::new(self.pk.policy, signatures)
    }
}

/// Sign `msg` under the policy of `sk`/`pk` (prepares the keys on every call; use
/// [`PolicySigner`] for repeated signing).
///
/// # Errors
/// As [`PolicySigner::new`] and [`PolicySigner::sign`].
pub fn sign_with_policy<P: SignatureProvider + ?Sized>(
    provider: &P,
    sk: &PolicySecretKey,
    pk: &PolicyPublicKey,
    msg: &[u8],
) -> Result<SignatureEnvelope, CryptoError> {
    PolicySigner::new(provider, sk, pk)?.sign(msg)
}

/// Check that `pk` may be registered (account creation, key rotation): its components match
/// its policy and every component key is valid for `provider` (for Ed25519: a curve point not
/// of small order, ADR-0011). All providers must decide alike; consensus depends on it.
///
/// # Errors
/// [`CryptoError::PolicyViolation`], [`CryptoError::InvalidKey`], unsupported algorithm.
pub fn validate_policy_public_key<P: SignatureProvider + ?Sized>(
    provider: &P,
    pk: &PolicyPublicKey,
) -> Result<(), CryptoError> {
    let algs = pk.policy.components();
    if pk.keys.len() != algs.len() {
        return Err(CryptoError::PolicyViolation(
            "component count does not match the policy",
        ));
    }
    for (key, &alg) in pk.keys.iter().zip(algs) {
        if key.algorithm() != alg {
            return Err(CryptoError::PolicyViolation(
                "component algorithm does not match the policy",
            ));
        }
        require_signature(provider, alg)?;
        provider.validate_public_key(key)?;
    }
    Ok(())
}

/// Verify `envelope` over `msg` for an account whose registered policy is `expected`.
///
/// `expected` comes from the verifier's state (e.g. the account record), **never** from the
/// envelope: an envelope claiming a different policy is rejected. Every component must verify.
///
/// # Errors
/// [`CryptoError::PolicyViolation`] on any policy mismatch; otherwise the first component failure.
pub fn verify_with_policy<P: SignatureProvider + ?Sized>(
    provider: &P,
    expected: SignaturePolicy,
    pk: &PolicyPublicKey,
    msg: &[u8],
    envelope: &SignatureEnvelope,
) -> Result<(), CryptoError> {
    if pk.policy != expected {
        return Err(CryptoError::PolicyViolation(
            "public key is not registered under this policy",
        ));
    }
    if envelope.policy != expected {
        return Err(CryptoError::PolicyViolation(
            "envelope policy differs from the account policy",
        ));
    }
    let algs = expected.components();
    if envelope.signatures.len() != algs.len() || pk.keys.len() != algs.len() {
        return Err(CryptoError::PolicyViolation(
            "component count does not match the policy",
        ));
    }
    for (index, ((sig, key), &alg)) in envelope
        .signatures
        .iter()
        .zip(&pk.keys)
        .zip(algs)
        .enumerate()
    {
        alg.require(AlgorithmKind::Signature)?;
        if sig.algorithm() != alg || key.algorithm() != alg {
            return Err(CryptoError::PolicyViolation(
                "component algorithm does not match the policy",
            ));
        }
        require_signature(provider, alg)?;
        provider.verify_raw(key, &component_message(pk, index, msg)?, sig)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_ids_round_trip() {
        for p in SignaturePolicy::ALL {
            assert_eq!(SignaturePolicy::from_u16(p.to_u16()), Ok(p));
            assert!(!p.components().is_empty());
        }
        assert!(SignaturePolicy::from_u16(0x0102).is_err());
    }

    #[test]
    fn only_the_hybrid_policy_is_experimental_and_it_needs_both() {
        let h = SignaturePolicy::HybridEd25519MlDsa65;
        assert!(h.is_experimental());
        assert_eq!(
            h.components(),
            &[AlgorithmId::Ed25519, AlgorithmId::MlDsa65]
        );
    }

    #[test]
    fn policy_keys_require_matching_components() -> Result<(), CryptoError> {
        let ed = PublicKey::from_raw(AlgorithmId::Ed25519, vec![1; 32])?;
        let ml = PublicKey::from_raw(AlgorithmId::MlDsa65, vec![2; 1952])?;
        let h = SignaturePolicy::HybridEd25519MlDsa65;
        assert!(PolicyPublicKey::new(h, vec![ed.clone()]).is_err());
        assert!(PolicyPublicKey::new(h, vec![ml.clone(), ed.clone()]).is_err());
        let pk = PolicyPublicKey::new(h, vec![ed.clone(), ml.clone()])?;
        assert_eq!(PolicyPublicKey::decode(&pk.encode()?)?, pk);
        // the commitment depends on the policy and on every key
        let single = PolicyPublicKey::new(SignaturePolicy::Ed25519, vec![ed])?;
        assert_ne!(single.commitment(), pk.commitment());
        Ok(())
    }

    #[test]
    fn component_messages_are_domain_separated() -> Result<(), CryptoError> {
        let ed = PublicKey::from_raw(AlgorithmId::Ed25519, vec![1; 32])?;
        let ml = PublicKey::from_raw(AlgorithmId::MlDsa65, vec![2; 1952])?;
        let pk = PolicyPublicKey::new(SignaturePolicy::HybridEd25519MlDsa65, vec![ed.clone(), ml])?;
        let m0 = component_message(&pk, 0, b"tx")?;
        let m1 = component_message(&pk, 1, b"tx")?;
        assert_ne!(m0, m1);
        assert!(m0.starts_with(SIGNATURE_DOMAIN));
        let single = PolicyPublicKey::new(SignaturePolicy::Ed25519, vec![ed])?;
        assert_ne!(component_message(&single, 0, b"tx")?, m0);
        assert!(component_message(&pk, 2, b"tx").is_err());
        // length prefix: (msg="ab") and (msg="a" followed by "b" elsewhere) cannot collide
        assert_ne!(
            component_message(&pk, 0, b"ab")?,
            component_message(&pk, 0, b"a")?
        );
        Ok(())
    }
}
