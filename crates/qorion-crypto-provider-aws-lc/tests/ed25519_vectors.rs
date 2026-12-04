//! EXP-002: Ed25519 verification edge cases across the two providers.
//!
//! Consensus requires that every node accepts exactly the same signatures. Ed25519
//! implementations differ on small-order and non-canonical points, `S` range checks and the
//! verification equation (Chalkias et al. 2020). This test runs the speccheck cases and the
//! Wycheproof EdDSA vectors through both providers' `verify_raw`, prints each decision, and
//! requires the two providers to agree on every vector.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use qorion_crypto::{AlgorithmId, PublicKey, Signature, SignatureProvider};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Accept/reject by one provider; a key or signature the provider refuses to parse is a reject.
fn accepts(p: &dyn SignatureProvider, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        PublicKey::from_raw(AlgorithmId::Ed25519, pk.to_vec()),
        Signature::from_raw(AlgorithmId::Ed25519, sig.to_vec()),
    ) else {
        return false; // wrong length: rejected by the encoding layer for both
    };
    p.verify_raw(&pk, msg, &sig).is_ok()
}

fn decisions(pk: &[u8], msg: &[u8], sig: &[u8]) -> (bool, bool) {
    (
        accepts(&RustCryptoProvider, pk, msg, sig),
        accepts(&AwsLcProvider, pk, msg, sig),
    )
}

fn mark(b: bool) -> &'static str {
    if b { "V" } else { "X" }
}

#[test]
fn speccheck_cases_agree() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/ed25519-speccheck/cases.json"
    ))
    .unwrap();
    let mut disagree = Vec::new();
    println!("speccheck case | RustCrypto | AWS-LC");
    for (i, c) in cases.as_array().unwrap().iter().enumerate() {
        let (r, a) = decisions(
            &hex(c["pub_key"].as_str().unwrap()),
            &hex(c["message"].as_str().unwrap()),
            &hex(c["signature"].as_str().unwrap()),
        );
        println!("{i:>14} | {:>10} | {:>6}", mark(r), mark(a));
        if r != a {
            disagree.push(i);
        }
    }
    assert!(
        disagree.is_empty(),
        "providers disagree on speccheck cases {disagree:?}"
    );
    // QORION rule (ADR-0011): of the twelve cases only case 3 (mixed-order A and R, valid
    // under both equations) is accepted
    let accepted: Vec<usize> = cases
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            accepts(
                &RustCryptoProvider,
                &hex(c["pub_key"].as_str().unwrap()),
                &hex(c["message"].as_str().unwrap()),
                &hex(c["signature"].as_str().unwrap()),
            )
        })
        .map(|(i, _)| i)
        .collect();
    assert_eq!(accepted, vec![3]);
}

#[test]
fn wycheproof_vectors_agree_and_match_expectations() {
    let w: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/wycheproof/ed25519_test.json"
    ))
    .unwrap();
    let (mut disagree, mut wrong) = (Vec::new(), Vec::new());
    let mut total = 0;
    for g in w["testGroups"].as_array().unwrap() {
        let pk = hex(g["publicKey"]["pk"].as_str().unwrap());
        for t in g["tests"].as_array().unwrap() {
            total += 1;
            let id = t["tcId"].as_u64().unwrap();
            let (r, a) = decisions(
                &pk,
                &hex(t["msg"].as_str().unwrap()),
                &hex(t["sig"].as_str().unwrap()),
            );
            if r != a {
                disagree.push((id, r, a, t["flags"].clone()));
            }
            // "acceptable" vectors may go either way; valid/invalid are binding
            match t["result"].as_str().unwrap() {
                "valid" if !(r && a) => wrong.push((id, "valid", r, a)),
                "invalid" if r || a => wrong.push((id, "invalid", r, a)),
                _ => {}
            }
        }
    }
    println!(
        "wycheproof: {total} vectors, {} disagreements, {} expectation mismatches",
        disagree.len(),
        wrong.len()
    );
    for d in &disagree {
        println!(
            "  disagree tc {}: rustcrypto {} aws-lc {} flags {}",
            d.0,
            mark(d.1),
            mark(d.2),
            d.3
        );
    }
    for x in &wrong {
        println!(
            "  mismatch tc {} expected {}: rustcrypto {} aws-lc {}",
            x.0,
            x.1,
            mark(x.2),
            mark(x.3)
        );
    }
    assert!(disagree.is_empty() && wrong.is_empty());
}
