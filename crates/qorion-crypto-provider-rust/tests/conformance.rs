//! The provider-independent conformance suite, run against the RustCrypto provider.

use qorion_crypto::conformance;
use qorion_crypto::{AlgorithmId, SignaturePolicy};
use qorion_crypto_provider_rust::RustCryptoProvider;

const P: RustCryptoProvider = RustCryptoProvider;

#[test]
fn ed25519() {
    conformance::signature_algorithm(&P, AlgorithmId::Ed25519);
}

#[test]
fn ml_dsa_65() {
    conformance::signature_algorithm(&P, AlgorithmId::MlDsa65);
}

#[test]
fn slh_dsa_sha2_192s() {
    conformance::signature_algorithm(&P, AlgorithmId::SlhDsaSha2_192s);
}

#[test]
fn slh_dsa_sha2_192f() {
    conformance::signature_algorithm(&P, AlgorithmId::SlhDsaSha2_192f);
}

#[test]
fn kind_checks() {
    conformance::signature_kind_checks(&P);
}

#[test]
fn policies() {
    for policy in SignaturePolicy::ALL {
        conformance::policy(&P, policy);
    }
}

#[test]
fn hybrid() {
    conformance::hybrid(&P);
}

#[test]
fn ml_kem_768() {
    conformance::kem_algorithm(&P, AlgorithmId::MlKem768);
}

#[test]
fn ed25519_validity_rule() {
    conformance::ed25519_validity_rule(&P);
}
