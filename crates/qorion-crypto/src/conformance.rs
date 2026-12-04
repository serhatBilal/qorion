//! Provider-independent conformance and negative tests (feature `conformance`).
//!
//! Every provider's test suite calls these functions, so all providers are held to the same
//! behaviour: round trips, rejection of tampered payloads, tampered/malformed signatures, wrong
//! public keys, wrong algorithm identifiers, policy downgrades and partial hybrid signatures.
//! Functions panic (via `assert!`) on the first violation; they are meant for `#[test]`s.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
#![allow(clippy::arithmetic_side_effects, missing_docs)]

use zeroize::Zeroizing;

use crate::algorithm::{AlgorithmId, AlgorithmKind};
use crate::error::CryptoError;
use crate::keys::{Ciphertext, PublicKey, SecretKey, Signature};
use crate::policy::{
    PolicyPublicKey, PolicySecretKey, SignatureEnvelope, SignaturePolicy, component_message,
    sign_with_policy, verify_with_policy,
};
use crate::provider::{KemProvider, SignatureProvider};

fn flip(bytes: &[u8], i: usize) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v[i] ^= 0x01;
    v
}

fn assert_rejected(r: Result<(), CryptoError>, what: &str) {
    match r {
        Err(CryptoError::VerificationFailed | CryptoError::MalformedSignature) => {}
        other => panic!("{what}: expected a verification failure, got {other:?}"),
    }
}

/// Raw signature behaviour of one algorithm.
pub fn signature_algorithm<P: SignatureProvider + ?Sized>(p: &P, alg: AlgorithmId) {
    let sizes = alg.sizes();
    let (sk, pk) = p.generate_signing_key(alg).unwrap();
    assert_eq!(pk.algorithm(), alg);
    assert_eq!(pk.as_bytes().len(), sizes.public_key);
    assert_eq!(sk.expose_secret().len(), sizes.secret_key);
    assert_eq!(p.derive_public_key(&sk).unwrap(), pk);
    p.validate_public_key(&pk).unwrap();

    // fresh keys differ
    let (sk2, pk2) = p.generate_signing_key(alg).unwrap();
    assert_ne!(pk, pk2);

    let msg = vec![0x5a_u8; 100];
    let sig = p.sign_raw(&sk, &msg).unwrap();
    assert_eq!(sig.algorithm(), alg);
    assert_eq!(sig.as_bytes().len(), sizes.output);
    p.verify_raw(&pk, &msg, &sig).unwrap();
    // empty message
    let e = p.sign_raw(&sk, b"").unwrap();
    p.verify_raw(&pk, b"", &e).unwrap();

    // tampered payload: first, middle and last byte; appended byte; empty
    for i in [0, msg.len() / 2, msg.len() - 1] {
        assert_rejected(p.verify_raw(&pk, &flip(&msg, i), &sig), "tampered payload");
    }
    let mut longer = msg.clone();
    longer.push(0);
    assert_rejected(p.verify_raw(&pk, &longer, &sig), "extended payload");
    assert_rejected(p.verify_raw(&pk, b"", &sig), "empty payload");

    // tampered signature
    for i in [0, sizes.output / 2, sizes.output - 1] {
        let bad = Signature::from_raw(alg, flip(sig.as_bytes(), i)).unwrap();
        assert_rejected(p.verify_raw(&pk, &msg, &bad), "tampered signature");
    }
    let zero = Signature::from_raw(alg, vec![0; sizes.output]).unwrap();
    assert_rejected(p.verify_raw(&pk, &msg, &zero), "all-zero signature");
    let ones = Signature::from_raw(alg, vec![0xff; sizes.output]).unwrap();
    assert_rejected(p.verify_raw(&pk, &msg, &ones), "all-ones signature");

    // malformed lengths never reach the provider
    assert!(Signature::from_raw(alg, sig.as_bytes()[1..].to_vec()).is_err());
    let mut ext = sig.as_bytes().to_vec();
    ext.push(0);
    assert!(Signature::from_raw(alg, ext).is_err());

    // wrong public key
    assert_rejected(p.verify_raw(&pk2, &msg, &sig), "wrong public key");
    let sig2 = p.sign_raw(&sk2, &msg).unwrap();
    assert_rejected(p.verify_raw(&pk, &msg, &sig2), "signature by another key");

    // wrong algorithm identifier: the same bytes relabelled are refused
    for other in AlgorithmId::ALL {
        if other == alg || other.kind() != AlgorithmKind::Signature {
            continue;
        }
        let relabelled = Signature::from_raw(other, vec![0; other.sizes().output]).unwrap();
        assert!(matches!(
            p.verify_raw(&pk, &msg, &relabelled),
            Err(CryptoError::AlgorithmMismatch { .. })
        ));
    }

    // a secret key survives its canonical encoding
    let back = SecretKey::decode(&sk.encode().unwrap()).unwrap();
    let s3 = p.sign_raw(&back, &msg).unwrap();
    p.verify_raw(&pk, &msg, &s3).unwrap();
    // a public key survives its canonical encoding
    let pk_back = PublicKey::decode(&pk.encode().unwrap()).unwrap();
    p.verify_raw(&pk_back, &msg, &sig).unwrap();
}

/// A provider refuses KEM keys and unsupported algorithms for signatures.
pub fn signature_kind_checks<P: SignatureProvider + ?Sized>(p: &P) {
    assert!(matches!(
        p.generate_signing_key(AlgorithmId::MlKem768),
        Err(CryptoError::WrongAlgorithmKind { .. })
    ));
    let kem_sk = SecretKey::from_raw(AlgorithmId::MlKem768, Zeroizing::new(vec![0; 64])).unwrap();
    assert!(p.sign_raw(&kem_sk, b"m").is_err());
    for alg in AlgorithmId::ALL {
        if alg.kind() == AlgorithmKind::Signature && !p.supports_signature(alg) {
            assert_eq!(
                p.generate_signing_key(alg).err(),
                Some(CryptoError::UnsupportedAlgorithm(alg))
            );
        }
    }
}

/// Policy-level behaviour for one registered policy.
pub fn policy<P: SignatureProvider + ?Sized>(p: &P, policy: SignaturePolicy) {
    let (sk, pk) = PolicySecretKey::generate(p, policy).unwrap();
    let msg = b"QORION conformance payload".to_vec();
    let env = sign_with_policy(p, &sk, &pk, &msg).unwrap();
    verify_with_policy(p, policy, &pk, &msg, &env).unwrap();

    // envelope encoding round trip
    let decoded = SignatureEnvelope::decode(&env.encode().unwrap()).unwrap();
    verify_with_policy(p, policy, &pk, &msg, &decoded).unwrap();

    // tampered payload
    assert!(verify_with_policy(p, policy, &pk, &flip(&msg, 0), &env).is_err());

    // the envelope is not valid under any other expected policy
    for other in SignaturePolicy::ALL {
        if other != policy {
            assert!(matches!(
                verify_with_policy(p, other, &pk, &msg, &env),
                Err(CryptoError::PolicyViolation(_))
            ));
        }
    }

    // a component signature over the raw message (no domain separation) is rejected
    for (i, alg) in policy.components().iter().enumerate() {
        let raw = p.sign_raw(&sk.keys()[i], &msg).unwrap();
        let mut sigs = env.signatures().to_vec();
        sigs[i] = raw;
        let forged = SignatureEnvelope::new(policy, sigs).unwrap();
        assert!(
            verify_with_policy(p, policy, &pk, &msg, &forged).is_err(),
            "{alg}: raw signature accepted"
        );
    }

    // a different account's keys
    let (_, pk_other) = PolicySecretKey::generate(p, policy).unwrap();
    assert!(verify_with_policy(p, policy, &pk_other, &msg, &env).is_err());

    // sign refuses a secret key that does not match the public key
    let (sk_other, _) = PolicySecretKey::generate(p, policy).unwrap();
    assert_eq!(
        sign_with_policy(p, &sk_other, &pk, &msg).err(),
        Some(CryptoError::InvalidKey)
    );
}

/// Hybrid-specific attacks: partial signatures, component swaps, stripping (downgrade).
pub fn hybrid<P: SignatureProvider + ?Sized>(p: &P) {
    let h = SignaturePolicy::HybridEd25519MlDsa65;
    let (sk, pk) = PolicySecretKey::generate(p, h).unwrap();
    let msg = b"hybrid".to_vec();
    let env = sign_with_policy(p, &sk, &pk, &msg).unwrap();
    let [ed_sig, ml_sig] = [env.signatures()[0].clone(), env.signatures()[1].clone()];

    // only one component present: not constructible, not decodable
    assert!(SignatureEnvelope::new(h, vec![ed_sig.clone()]).is_err());
    assert!(SignatureEnvelope::new(h, vec![ml_sig.clone(), ed_sig.clone()]).is_err());
    let mut enc = env.encode().unwrap();
    enc[4] = 1; // component count
    assert!(SignatureEnvelope::decode(&enc).is_err());

    // exactly one invalid component fails the whole envelope (strict AND), either position
    let bad_ed = Signature::from_raw(AlgorithmId::Ed25519, flip(ed_sig.as_bytes(), 3)).unwrap();
    let bad_ml = Signature::from_raw(AlgorithmId::MlDsa65, flip(ml_sig.as_bytes(), 3)).unwrap();
    for sigs in [vec![bad_ed, ml_sig.clone()], vec![ed_sig.clone(), bad_ml]] {
        let e = SignatureEnvelope::new(h, sigs).unwrap();
        assert!(
            verify_with_policy(p, h, &pk, &msg, &e).is_err(),
            "partial hybrid accepted"
        );
    }

    // stripping: the Ed25519 half presented as a single-algorithm Ed25519 signature
    let ed_only =
        PolicyPublicKey::new(SignaturePolicy::Ed25519, vec![pk.keys()[0].clone()]).unwrap();
    let stripped = SignatureEnvelope::new(SignaturePolicy::Ed25519, vec![ed_sig.clone()]).unwrap();
    assert!(verify_with_policy(p, SignaturePolicy::Ed25519, &ed_only, &msg, &stripped).is_err());
    // ... and the ML-DSA half as a single ML-DSA-65 signature
    let ml_only =
        PolicyPublicKey::new(SignaturePolicy::MlDsa65, vec![pk.keys()[1].clone()]).unwrap();
    let stripped = SignatureEnvelope::new(SignaturePolicy::MlDsa65, vec![ml_sig.clone()]).unwrap();
    assert!(verify_with_policy(p, SignaturePolicy::MlDsa65, &ml_only, &msg, &stripped).is_err());

    // the component messages bind the other component's key: replacing the ML-DSA key breaks
    // the Ed25519 component too
    let (_, other) = p.generate_signing_key(AlgorithmId::MlDsa65).unwrap();
    let mixed = PolicyPublicKey::new(h, vec![pk.keys()[0].clone(), other]).unwrap();
    let m0 = component_message(&mixed, 0, &msg).unwrap();
    assert_rejected(
        p.verify_raw(&pk.keys()[0], &m0, &ed_sig),
        "Ed25519 under another composite",
    );
}

/// KEM behaviour of one algorithm.
/// QORION Ed25519 validity rule (ADR-0011): signatures with a small-order public key `A` or
/// a small-order `R` are rejected, mixed-order ones that satisfy the equation are accepted.
/// Vectors: ed25519-speccheck cases 0, 1, 2 (reject) and 3 (accept), Chalkias et al. 2020;
/// all four were produced by that project, not by QORION.
pub fn ed25519_validity_rule<P: SignatureProvider + ?Sized>(p: &P) {
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    // (message, public key, signature, accepted)
    let cases = [
        (
            "8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a0000000000000000000000000000000000000000000000000000000000000000",
            false,
        ),
        (
            "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
            false,
        ),
        (
            "aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab",
            "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e",
            false,
        ),
        (
            "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
            "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
            "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009",
            true,
        ),
    ];
    for (i, (m, pk, sig, ok)) in cases.into_iter().enumerate() {
        let pk = PublicKey::from_raw(AlgorithmId::Ed25519, hex(pk)).unwrap();
        let sig = Signature::from_raw(AlgorithmId::Ed25519, hex(sig)).unwrap();
        assert_eq!(
            p.verify_raw(&pk, &hex(m), &sig).is_ok(),
            ok,
            "speccheck case {i}"
        );
    }
    // Key registration uses the same rule (ADR-0011): `validate_public_key` rejects a
    // small-order key (speccheck's A of cases 0/1) and a string that is not a curve point
    // (y = 2 has no x on edwards25519), and accepts a mixed-order key (case 3).
    let key = |h: &str| PublicKey::from_raw(AlgorithmId::Ed25519, hex(h)).unwrap();
    assert!(
        p.validate_public_key(&key(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
        ))
        .is_err(),
        "small-order key accepted for registration"
    );
    assert!(
        p.validate_public_key(&key(
            "0200000000000000000000000000000000000000000000000000000000000000"
        ))
        .is_err(),
        "non-point accepted for registration"
    );
    assert!(
        p.validate_public_key(&key(
            "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d"
        ))
        .is_ok()
    );
}

pub fn kem_algorithm<P: KemProvider + ?Sized>(p: &P, alg: AlgorithmId) {
    let sizes = alg.sizes();
    let (sk, pk) = p.generate_kem_key(alg).unwrap();
    assert_eq!(pk.as_bytes().len(), sizes.public_key);
    assert_eq!(sk.expose_secret().len(), sizes.secret_key);
    // the encapsulation key is a function of the secret key (seed form)
    assert_eq!(p.derive_kem_public_key(&sk).unwrap(), pk);
    let (ct, ss) = p.encapsulate(&pk).unwrap();
    assert_eq!(ct.as_bytes().len(), sizes.output);
    let ss2 = p.decapsulate(&sk, &ct).unwrap();
    assert_eq!(ss.expose_secret(), ss2.expose_secret());
    // two encapsulations differ
    let (ct_b, ss_b) = p.encapsulate(&pk).unwrap();
    assert_ne!(ct, ct_b);
    assert_ne!(ss.expose_secret(), ss_b.expose_secret());
    // implicit rejection: a tampered ciphertext yields a different secret, not the real one
    let bad = Ciphertext::from_raw(alg, flip(ct.as_bytes(), 0)).unwrap();
    let ss_bad = p.decapsulate(&sk, &bad).unwrap();
    assert_ne!(ss.expose_secret(), ss_bad.expose_secret());
    // another key cannot decapsulate
    let (sk_other, _) = p.generate_kem_key(alg).unwrap();
    let ss_other = p.decapsulate(&sk_other, &ct).unwrap();
    assert_ne!(ss.expose_secret(), ss_other.expose_secret());
    // KEM keys are refused by signature-kind checks
    assert!(matches!(
        p.generate_kem_key(AlgorithmId::MlDsa65),
        Err(CryptoError::WrongAlgorithmKind { .. })
    ));
    let sig_sk = SecretKey::from_raw(AlgorithmId::MlDsa65, Zeroizing::new(vec![0; 32])).unwrap();
    assert!(matches!(
        p.derive_kem_public_key(&sig_sk),
        Err(CryptoError::WrongAlgorithmKind { .. })
    ));
    // secret key canonical encoding round trip
    let back = SecretKey::decode(&sk.encode().unwrap()).unwrap();
    assert_eq!(
        p.decapsulate(&back, &ct).unwrap().expose_secret(),
        ss.expose_secret()
    );
}
