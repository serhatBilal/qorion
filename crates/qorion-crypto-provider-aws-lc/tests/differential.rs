//! Differential tests: AWS-LC versus RustCrypto.
//!
//! * Key generation from the same seed yields the same public key (FIPS 204 KeyGen_internal,
//!   RFC 8032), so both implement the same deterministic key derivation.
//! * Signatures produced by either provider verify under the other, for raw messages and for the
//!   policy layer (including the hybrid policy).
//! * Signatures rejected by one provider are rejected by the other for a set of tampered inputs.
//! * ML-KEM-768 interoperates in both directions (RustCrypto provider vs. aws-lc-rs directly).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use aws_lc_rs::kem::{Ciphertext as AwsCiphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use qorion_crypto::{
    AlgorithmId, Ciphertext, KemProvider, PolicySecretKey, PolicySigner, PublicKey, SecretKey,
    Signature, SignaturePolicy, SignatureProvider, verify_with_policy,
};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;
use zeroize::Zeroizing;

const AWS: AwsLcProvider = AwsLcProvider;
const RC: RustCryptoProvider = RustCryptoProvider;
const ALGS: [AlgorithmId; 2] = [AlgorithmId::Ed25519, AlgorithmId::MlDsa65];

fn seeded(alg: AlgorithmId, byte: u8) -> SecretKey {
    SecretKey::from_raw(alg, Zeroizing::new(vec![byte; 32])).unwrap()
}

#[test]
fn same_seed_same_public_key() {
    for alg in ALGS {
        for byte in [0u8, 1, 0x42, 0xff] {
            let sk = seeded(alg, byte);
            assert_eq!(
                AWS.derive_public_key(&sk).unwrap(),
                RC.derive_public_key(&sk).unwrap(),
                "{alg}, seed byte {byte}"
            );
        }
        // random keys from each provider
        let (sk, pk) = AWS.generate_signing_key(alg).unwrap();
        assert_eq!(RC.derive_public_key(&sk).unwrap(), pk);
        let (sk, pk) = RC.generate_signing_key(alg).unwrap();
        assert_eq!(AWS.derive_public_key(&sk).unwrap(), pk);
    }
}

#[test]
fn cross_verification_raw() {
    for alg in ALGS {
        let (sk, pk) = RC.generate_signing_key(alg).unwrap();
        for len in [0usize, 1, 100, 1024, 4096, 16384] {
            let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let by_rc = RC.sign_raw(&sk, &msg).unwrap();
            let by_aws = AWS.sign_raw(&sk, &msg).unwrap();
            AWS.verify_raw(&pk, &msg, &by_rc).unwrap();
            RC.verify_raw(&pk, &msg, &by_aws).unwrap();
            // Ed25519 is deterministic: both must produce identical signatures
            if alg == AlgorithmId::Ed25519 {
                assert_eq!(by_rc, by_aws);
            }
        }
    }
}

#[test]
fn ml_dsa_signing_is_hedged_in_both() {
    let (sk, _) = RC.generate_signing_key(AlgorithmId::MlDsa65).unwrap();
    for p in [&RC as &dyn SignatureProvider, &AWS] {
        let a = p.sign_raw(&sk, b"m").unwrap();
        let b = p.sign_raw(&sk, b"m").unwrap();
        assert_ne!(a, b, "{}: ML-DSA signing appears deterministic", p.name());
    }
}

#[test]
fn rejections_agree() {
    for alg in ALGS {
        let (sk, pk) = RC.generate_signing_key(alg).unwrap();
        let msg = vec![7u8; 100];
        let sig = RC.sign_raw(&sk, &msg).unwrap();
        let n = alg.sizes().output;
        for i in [0, 1, n / 3, n / 2, n - 2, n - 1] {
            for bit in [0x01u8, 0x80] {
                let mut b = sig.as_bytes().to_vec();
                b[i] ^= bit;
                let bad = Signature::from_raw(alg, b).unwrap();
                let rc = RC.verify_raw(&pk, &msg, &bad).is_ok();
                let aws = AWS.verify_raw(&pk, &msg, &bad).is_ok();
                assert_eq!(
                    rc, aws,
                    "{alg}: providers disagree at byte {i} bit {bit:#x}"
                );
                assert!(!rc, "{alg}: tampered signature accepted at byte {i}");
            }
        }
    }
}

#[test]
fn ed25519_non_canonical_s_rejected_by_both() {
    // s + L (group order) gives the same verification equation for a cofactorless verifier that
    // does not check s < L; both providers must reject it (malleability).
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let (sk, pk) = RC.generate_signing_key(AlgorithmId::Ed25519).unwrap();
    let sig = RC.sign_raw(&sk, b"m").unwrap();
    let mut b = sig.as_bytes().to_vec();
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(b[32 + i]) + u16::from(L[i]) + carry;
        b[32 + i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    let bad = Signature::from_raw(AlgorithmId::Ed25519, b).unwrap();
    assert!(RC.verify_raw(&pk, b"m", &bad).is_err());
    assert!(AWS.verify_raw(&pk, b"m", &bad).is_err());
}

#[test]
fn cross_verification_policy() {
    for policy in [
        SignaturePolicy::Ed25519,
        SignaturePolicy::MlDsa65,
        SignaturePolicy::HybridEd25519MlDsa65,
    ] {
        let (sk, pk) = PolicySecretKey::generate(&RC, policy).unwrap();
        let msg = b"policy differential".to_vec();
        let env_rc = PolicySigner::new(&RC, &sk, &pk)
            .unwrap()
            .sign(&msg)
            .unwrap();
        let env_aws = PolicySigner::new(&AWS, &sk, &pk)
            .unwrap()
            .sign(&msg)
            .unwrap();
        verify_with_policy(&AWS, policy, &pk, &msg, &env_rc).unwrap();
        verify_with_policy(&RC, policy, &pk, &msg, &env_aws).unwrap();
    }
}

#[test]
fn ml_kem_768_interoperates_both_directions() {
    // RustCrypto key pair; aws-lc-rs encapsulates; RustCrypto decapsulates.
    let (sk, pk) = RC.generate_kem_key(AlgorithmId::MlKem768).unwrap();
    let ek = EncapsulationKey::new(&ML_KEM_768, pk.as_bytes()).unwrap();
    let (ct, ss) = ek.encapsulate().unwrap();
    let ct = Ciphertext::from_raw(AlgorithmId::MlKem768, ct.as_ref().to_vec()).unwrap();
    let ss_rc = RC.decapsulate(&sk, &ct).unwrap();
    assert_eq!(ss.as_ref(), ss_rc.expose_secret());

    // aws-lc-rs key pair; RustCrypto encapsulates; aws-lc-rs decapsulates.
    let dk = DecapsulationKey::generate(&ML_KEM_768).unwrap();
    let ek = dk.encapsulation_key().unwrap();
    let pk = PublicKey::from_raw(
        AlgorithmId::MlKem768,
        ek.key_bytes().unwrap().as_ref().to_vec(),
    )
    .unwrap();
    let (ct, ss_rc) = RC.encapsulate(&pk).unwrap();
    let ss_aws = dk.decapsulate(AwsCiphertext::from(ct.as_bytes())).unwrap();
    assert_eq!(ss_aws.as_ref(), ss_rc.expose_secret());
}
