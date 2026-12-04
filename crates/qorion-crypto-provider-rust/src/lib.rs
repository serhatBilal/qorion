//! QORION cryptography provider backed by pure-Rust implementations:
//!
//! | algorithm | crate | notes |
//! |---|---|---|
//! | Ed25519 | `ed25519-dalek` 3.0.0 | `verify_strict` (rejects non-canonical encodings, small-order keys) |
//! | ML-DSA-65 | `ml-dsa` 0.1.2 | FIPS 204 hedged signing, empty context |
//! | SLH-DSA-SHA2-192s/f | `slh-dsa` 0.2.0 | FIPS 205 hedged signing (fresh `n`-byte `opt_rand`), empty context |
//! | ML-KEM-768 | `ml-kem` 0.3.4 | FIPS 203 |
//!
//! The RustCrypto PQC crates state that they **have never been independently audited**; neither
//! has this provider. Randomness comes from the operating system (`getrandom`).
//!
//! Where an upstream API takes an infallible RNG (SLH-DSA key generation, ML-KEM encapsulation),
//! the OS RNG is wrapped in `rand_core::UnwrapErr`: an OS RNG failure aborts the operation with a
//! panic instead of returning an error. This is recorded in `docs/security/threat-model.md`.

use ed25519_dalek::Signer as _;
use getrandom::SysRng;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65};
use ml_kem::kem::{Decapsulate as _, Encapsulate as _, KeyExport as _};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use qorion_crypto::provider::{require_same, require_signature};
use qorion_crypto::{
    AlgorithmId, AlgorithmKind, Ciphertext, CryptoError, KemProvider, PreparedSigner, ProviderInfo,
    PublicKey, SecretKey, SharedSecret, Signature, SignatureProvider,
};
use rand_core::UnwrapErr;
use slh_dsa::{ParameterSet, Sha2_192f, Sha2_192s};
use zeroize::Zeroizing;

const SIGNATURE_ALGORITHMS: &[AlgorithmId] = &[
    AlgorithmId::Ed25519,
    AlgorithmId::MlDsa65,
    AlgorithmId::SlhDsaSha2_192s,
    AlgorithmId::SlhDsaSha2_192f,
];
const KEM_ALGORITHMS: &[AlgorithmId] = &[AlgorithmId::MlKem768];

/// The RustCrypto provider. Stateless.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustCryptoProvider;

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::fill(out.as_mut()).map_err(|_| CryptoError::Randomness)?;
    Ok(out)
}

fn secret_array<const N: usize>(sk: &SecretKey) -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; N]);
    if sk.expose_secret().len() != N {
        return Err(CryptoError::InvalidLength {
            what: "secret key",
            expected: N,
            found: sk.expose_secret().len(),
        });
    }
    out.copy_from_slice(sk.expose_secret());
    Ok(out)
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CryptoError> {
    <[u8; N]>::try_from(bytes).map_err(|_| CryptoError::InvalidLength {
        what: "input",
        expected: N,
        found: bytes.len(),
    })
}

// ---------------------------------------------------------------------- Ed25519

struct Ed25519Signer {
    key: ed25519_dalek::SigningKey, // zeroized on drop (feature "zeroize")
    public: PublicKey,
}

impl PreparedSigner for Ed25519Signer {
    fn algorithm(&self) -> AlgorithmId {
        AlgorithmId::Ed25519
    }
    fn public_key(&self) -> &PublicKey {
        &self.public
    }
    fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        let sig = self
            .key
            .try_sign(msg)
            .map_err(|_| CryptoError::Provider("ed25519 sign"))?;
        Signature::from_raw(AlgorithmId::Ed25519, sig.to_bytes().to_vec())
    }
}

fn ed25519_signer(sk: &SecretKey) -> Result<Ed25519Signer, CryptoError> {
    let seed = secret_array::<32>(sk)?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = PublicKey::from_raw(
        AlgorithmId::Ed25519,
        key.verifying_key().to_bytes().to_vec(),
    )?;
    Ok(Ed25519Signer { key, public })
}

fn ed25519_public(pk: &PublicKey) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&array::<32>(pk.as_bytes())?)
        .map_err(|_| CryptoError::InvalidKey)?;
    if vk.is_weak() {
        return Err(CryptoError::InvalidKey);
    }
    Ok(vk)
}

fn ed25519_verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
    let vk = ed25519_public(pk)?;
    let s = ed25519_dalek::Signature::from_bytes(&array::<64>(sig.as_bytes())?);
    vk.verify_strict(msg, &s)
        .map_err(|_| CryptoError::VerificationFailed)
}

// ---------------------------------------------------------------------- ML-DSA-65

struct MlDsa65Signer {
    key: Box<ExpandedSigningKey<MlDsa65>>, // zeroized on drop (feature "zeroize")
    public: PublicKey,
}

impl PreparedSigner for MlDsa65Signer {
    fn algorithm(&self) -> AlgorithmId {
        AlgorithmId::MlDsa65
    }
    fn public_key(&self) -> &PublicKey {
        &self.public
    }
    fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        // FIPS 204 Algorithm 2 (hedged), empty context string.
        let sig = self
            .key
            .sign_randomized(msg, &[], &mut SysRng)
            .map_err(|_| CryptoError::Provider("ml-dsa sign"))?;
        Signature::from_raw(AlgorithmId::MlDsa65, sig.encode().to_vec())
    }
}

fn ml_dsa_signer(sk: &SecretKey) -> Result<MlDsa65Signer, CryptoError> {
    let seed = secret_array::<32>(sk)?;
    let xi = ml_dsa::Seed::from(*seed);
    let key = Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(&xi));
    let public = PublicKey::from_raw(AlgorithmId::MlDsa65, key.verifying_key().encode().to_vec())?;
    Ok(MlDsa65Signer { key, public })
}

fn ml_dsa_verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_bytes())
        .map_err(|_| CryptoError::InvalidKey)?;
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    let s = ml_dsa::Signature::<MlDsa65>::try_from(sig.as_bytes())
        .map_err(|_| CryptoError::MalformedSignature)?;
    if vk.verify_with_context(msg, &[], &s) {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed)
    }
}

// ---------------------------------------------------------------------- SLH-DSA

struct SlhDsaSigner<P: ParameterSet> {
    alg: AlgorithmId,
    key: slh_dsa::SigningKey<P>, // zeroized on drop (feature "zeroize")
    public: PublicKey,
}

impl<P: ParameterSet> PreparedSigner for SlhDsaSigner<P> {
    fn algorithm(&self) -> AlgorithmId {
        self.alg
    }
    fn public_key(&self) -> &PublicKey {
        &self.public
    }
    fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        // FIPS 205 Algorithm 22 (hedged: fresh opt_rand of n bytes), empty context string.
        let rand = random::<24>()?; // n = 24 for the 192-bit parameter sets
        let sig = self
            .key
            .try_sign_with_context(msg, &[], Some(rand.as_slice()))
            .map_err(|_| CryptoError::Provider("slh-dsa sign"))?;
        Signature::from_raw(self.alg, sig.to_vec())
    }
}

fn slh_signer<P: ParameterSet>(
    alg: AlgorithmId,
    sk: &SecretKey,
) -> Result<SlhDsaSigner<P>, CryptoError> {
    let key = slh_dsa::SigningKey::<P>::try_from(sk.expose_secret())
        .map_err(|_| CryptoError::InvalidKey)?;
    let public = PublicKey::from_raw(alg, key.as_ref().to_vec())?;
    Ok(SlhDsaSigner { alg, key, public })
}

fn slh_generate<P: ParameterSet>(alg: AlgorithmId) -> Result<SecretKey, CryptoError> {
    let key = slh_dsa::SigningKey::<P>::new(&mut UnwrapErr(SysRng));
    SecretKey::from_raw(alg, Zeroizing::new(key.to_vec()))
}

fn slh_verify<P: ParameterSet>(
    pk: &PublicKey,
    msg: &[u8],
    sig: &Signature,
) -> Result<(), CryptoError> {
    let vk =
        slh_dsa::VerifyingKey::<P>::try_from(pk.as_bytes()).map_err(|_| CryptoError::InvalidKey)?;
    let s = slh_dsa::Signature::<P>::try_from(sig.as_bytes())
        .map_err(|_| CryptoError::MalformedSignature)?;
    vk.try_verify_with_context(msg, &[], &s)
        .map_err(|_| CryptoError::VerificationFailed)
}

// ---------------------------------------------------------------------- provider

impl ProviderInfo for RustCryptoProvider {
    fn name(&self) -> &'static str {
        "rustcrypto"
    }
    fn backend_versions(&self) -> &'static str {
        "ed25519-dalek 3.0.0; ml-dsa 0.1.2; slh-dsa 0.2.0; ml-kem 0.3.4"
    }
}

impl SignatureProvider for RustCryptoProvider {
    fn signature_algorithms(&self) -> &'static [AlgorithmId] {
        SIGNATURE_ALGORITHMS
    }

    fn generate_signing_key(
        &self,
        alg: AlgorithmId,
    ) -> Result<(SecretKey, PublicKey), CryptoError> {
        require_signature(self, alg)?;
        let sk = match alg {
            AlgorithmId::Ed25519 | AlgorithmId::MlDsa65 => {
                SecretKey::from_raw(alg, Zeroizing::new(random::<32>()?.to_vec()))?
            }
            AlgorithmId::SlhDsaSha2_192s => slh_generate::<Sha2_192s>(alg)?,
            AlgorithmId::SlhDsaSha2_192f => slh_generate::<Sha2_192f>(alg)?,
            other => return Err(CryptoError::UnsupportedAlgorithm(other)),
        };
        let pk = self.derive_public_key(&sk)?;
        Ok((sk, pk))
    }

    fn derive_public_key(&self, sk: &SecretKey) -> Result<PublicKey, CryptoError> {
        Ok(self.signer(sk)?.public_key().clone())
    }

    fn validate_public_key(&self, pk: &PublicKey) -> Result<(), CryptoError> {
        require_signature(self, pk.algorithm())?;
        match pk.algorithm() {
            AlgorithmId::Ed25519 => ed25519_public(pk).map(|_| ()),
            // Every byte string of the right length decodes to an ML-DSA public key (FIPS 204
            // pkDecode has no invalid inputs); SLH-DSA likewise (PK.seed || PK.root).
            AlgorithmId::MlDsa65 => EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_bytes())
                .map(|_| ())
                .map_err(|_| CryptoError::InvalidKey),
            AlgorithmId::SlhDsaSha2_192s => {
                slh_dsa::VerifyingKey::<Sha2_192s>::try_from(pk.as_bytes())
                    .map(|_| ())
                    .map_err(|_| CryptoError::InvalidKey)
            }
            AlgorithmId::SlhDsaSha2_192f => {
                slh_dsa::VerifyingKey::<Sha2_192f>::try_from(pk.as_bytes())
                    .map(|_| ())
                    .map_err(|_| CryptoError::InvalidKey)
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }

    fn signer(&self, sk: &SecretKey) -> Result<Box<dyn PreparedSigner>, CryptoError> {
        require_signature(self, sk.algorithm())?;
        Ok(match sk.algorithm() {
            AlgorithmId::Ed25519 => Box::new(ed25519_signer(sk)?),
            AlgorithmId::MlDsa65 => Box::new(ml_dsa_signer(sk)?),
            alg @ AlgorithmId::SlhDsaSha2_192s => Box::new(slh_signer::<Sha2_192s>(alg, sk)?),
            alg @ AlgorithmId::SlhDsaSha2_192f => Box::new(slh_signer::<Sha2_192f>(alg, sk)?),
            other => return Err(CryptoError::UnsupportedAlgorithm(other)),
        })
    }

    fn verify_raw(&self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        require_same(pk, sig)?;
        require_signature(self, pk.algorithm())?;
        match pk.algorithm() {
            AlgorithmId::Ed25519 => ed25519_verify(pk, msg, sig),
            AlgorithmId::MlDsa65 => ml_dsa_verify(pk, msg, sig),
            AlgorithmId::SlhDsaSha2_192s => slh_verify::<Sha2_192s>(pk, msg, sig),
            AlgorithmId::SlhDsaSha2_192f => slh_verify::<Sha2_192f>(pk, msg, sig),
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }
}

// ---------------------------------------------------------------------- ML-KEM-768

fn require_kem(alg: AlgorithmId) -> Result<(), CryptoError> {
    alg.require(AlgorithmKind::Kem)?;
    if KEM_ALGORITHMS.contains(&alg) {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedAlgorithm(alg))
    }
}

fn ml_kem_dk(sk: &SecretKey) -> Result<DecapsulationKey<MlKem768>, CryptoError> {
    let seed = secret_array::<64>(sk)?;
    Ok(DecapsulationKey::<MlKem768>::from_seed(ml_kem::Seed::from(
        *seed,
    )))
}

fn ml_kem_ek_bytes(dk: &DecapsulationKey<MlKem768>) -> Vec<u8> {
    dk.encapsulation_key().to_bytes().to_vec()
}

impl KemProvider for RustCryptoProvider {
    fn derive_kem_public_key(&self, sk: &SecretKey) -> Result<PublicKey, CryptoError> {
        require_kem(sk.algorithm())?;
        PublicKey::from_raw(sk.algorithm(), ml_kem_ek_bytes(&ml_kem_dk(sk)?))
    }

    fn kem_algorithms(&self) -> &'static [AlgorithmId] {
        KEM_ALGORITHMS
    }

    fn generate_kem_key(&self, alg: AlgorithmId) -> Result<(SecretKey, PublicKey), CryptoError> {
        require_kem(alg)?;
        let sk = SecretKey::from_raw(alg, Zeroizing::new(random::<64>()?.to_vec()))?;
        let pk = PublicKey::from_raw(alg, ml_kem_ek_bytes(&ml_kem_dk(&sk)?))?;
        Ok((sk, pk))
    }

    fn encapsulate(&self, pk: &PublicKey) -> Result<(Ciphertext, SharedSecret), CryptoError> {
        require_kem(pk.algorithm())?;
        let key = ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(pk.as_bytes())
            .map_err(|_| CryptoError::InvalidKey)?;
        // FIPS 203 encapsulation-key check (modulus check) happens in `new`.
        let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| CryptoError::InvalidKey)?;
        let (ct, ss) = ek.encapsulate_with_rng(&mut UnwrapErr(SysRng));
        Ok((
            Ciphertext::from_raw(pk.algorithm(), ct.to_vec())?,
            SharedSecret::from_raw(Zeroizing::new(ss.to_vec()))?,
        ))
    }

    fn decapsulate(&self, sk: &SecretKey, ct: &Ciphertext) -> Result<SharedSecret, CryptoError> {
        require_kem(sk.algorithm())?;
        if sk.algorithm() != ct.algorithm() {
            return Err(CryptoError::AlgorithmMismatch {
                expected: sk.algorithm(),
                found: ct.algorithm(),
            });
        }
        let dk = ml_kem_dk(sk)?;
        let c = ml_kem::Ciphertext::<MlKem768>::try_from(ct.as_bytes())
            .map_err(|_| CryptoError::MalformedSignature)?;
        let ss = dk.decapsulate(&c);
        SharedSecret::from_raw(Zeroizing::new(ss.to_vec()))
    }
}
