//! Differential: both providers make the same Ed25519 decisions on arbitrary inputs
//! (ADR-0011): key registration (`validate_public_key`) and verification. Input: 32-byte key,
//! 64-byte signature, message.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qorion_crypto::{AlgorithmId, PublicKey, Signature, SignatureProvider};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;

fuzz_target!(|data: &[u8]| {
    if data.len() < 96 {
        return;
    }
    let pk = PublicKey::from_raw(AlgorithmId::Ed25519, data[..32].to_vec()).expect("length");
    let sig = Signature::from_raw(AlgorithmId::Ed25519, data[32..96].to_vec()).expect("length");
    let msg = &data[96..];
    assert_eq!(
        RustCryptoProvider.validate_public_key(&pk).is_ok(),
        AwsLcProvider.validate_public_key(&pk).is_ok(),
        "providers disagree on key validity"
    );
    let r = RustCryptoProvider.verify_raw(&pk, msg, &sig).is_ok();
    let a = AwsLcProvider.verify_raw(&pk, msg, &sig).is_ok();
    assert_eq!(r, a, "providers disagree");
});
