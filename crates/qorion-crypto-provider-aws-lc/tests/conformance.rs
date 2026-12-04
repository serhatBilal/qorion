//! The provider-independent conformance suite, run against the AWS-LC provider.

use qorion_crypto::conformance;
use qorion_crypto::{AlgorithmId, SignaturePolicy};
use qorion_crypto_provider_aws_lc::AwsLcProvider;

const P: AwsLcProvider = AwsLcProvider;

#[test]
fn ed25519() {
    conformance::signature_algorithm(&P, AlgorithmId::Ed25519);
}

#[test]
fn ml_dsa_65() {
    conformance::signature_algorithm(&P, AlgorithmId::MlDsa65);
}

#[test]
fn kind_checks() {
    conformance::signature_kind_checks(&P);
}

#[test]
fn supported_policies() {
    for policy in [
        SignaturePolicy::Ed25519,
        SignaturePolicy::MlDsa65,
        SignaturePolicy::HybridEd25519MlDsa65,
    ] {
        conformance::policy(&P, policy);
    }
}

#[test]
fn hybrid() {
    conformance::hybrid(&P);
}

#[test]
fn ed25519_validity_rule() {
    conformance::ed25519_validity_rule(&P);
}
