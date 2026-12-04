//! Third-party vectors for the post-quantum algorithms, through QORION's provider interfaces
//! (`test-vectors/README.md` for provenance).
//!
//! * Wycheproof ML-DSA-65 verify: both providers must give the expected result and agree.
//! * Wycheproof ML-DSA-65 sign (seed): the public key derived from the 32-byte seed must match,
//!   with both providers; the vector signatures must verify (hedged signing cannot reproduce
//!   them byte for byte).
//! * Wycheproof ML-KEM-768 keygen (seed), decapsulation and encapsulation-key checks (RustCrypto;
//!   the AWS-LC provider has no KEM, see its crate docs).
//! * NIST ACVP SLH-DSA-SHA2-192s/192f keyGen and sigVer (RustCrypto, the only SLH-DSA provider).
//!
//! QORION signs and verifies with an empty FIPS 204/205 context string (ADR-0007), so vectors
//! with a non-empty context, or for the "internal" interface, are counted and skipped here;
//! the SLH-DSA ones are run against the implementation directly in the RustCrypto provider's
//! tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use qorion_crypto::{
    AlgorithmId, Ciphertext, KemProvider, PublicKey, SecretKey, Signature, SignatureProvider,
};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;
use serde_json::Value;
use zeroize::Zeroizing;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn json(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn accepts(p: &dyn SignatureProvider, alg: AlgorithmId, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        PublicKey::from_raw(alg, pk.to_vec()),
        Signature::from_raw(alg, sig.to_vec()),
    ) else {
        return false;
    };
    p.verify_raw(&pk, msg, &sig).is_ok()
}

#[test]
fn wycheproof_mldsa65_verify() {
    let w = json(include_str!(
        "../../../test-vectors/wycheproof/mldsa_65_verify_test.json"
    ));
    let (mut run, mut skipped, mut failures) = (0, 0, Vec::new());
    for g in w["testGroups"].as_array().unwrap() {
        let pk = hex(str_of(g, "publicKey"));
        for t in g["tests"].as_array().unwrap() {
            if !str_of(t, "ctx").is_empty() {
                skipped += 1;
                continue;
            }
            run += 1;
            let (msg, sig) = (hex(str_of(t, "msg")), hex(str_of(t, "sig")));
            let r = accepts(&RustCryptoProvider, AlgorithmId::MlDsa65, &pk, &msg, &sig);
            let a = accepts(&AwsLcProvider, AlgorithmId::MlDsa65, &pk, &msg, &sig);
            let want = str_of(t, "result") == "valid";
            if r != want || a != want {
                failures.push((t["tcId"].as_u64().unwrap(), want, r, a, t["flags"].clone()));
            }
        }
    }
    println!(
        "ML-DSA-65 verify: {run} run, {skipped} skipped (non-empty context), {} failures",
        failures.len()
    );
    for f in &failures {
        println!(
            "  tc {} expected {} rustcrypto {} aws-lc {} flags {}",
            f.0, f.1, f.2, f.3, f.4
        );
    }
    assert!(run > 200 && failures.is_empty());
}

#[test]
fn wycheproof_mldsa65_seed_keygen_and_signatures() {
    let w = json(include_str!(
        "../../../test-vectors/wycheproof/mldsa_65_sign_seed_test.json"
    ));
    let (mut keys, mut sigs, mut skipped, mut failures) = (0, 0, 0, Vec::new());
    for g in w["testGroups"].as_array().unwrap() {
        let seed = hex(str_of(g, "privateSeed"));
        let expected_pk = hex(str_of(g, "publicKey"));
        let sk = SecretKey::from_raw(AlgorithmId::MlDsa65, Zeroizing::new(seed));
        for t in g["tests"].as_array().unwrap() {
            let valid = str_of(t, "result") == "valid";
            let flags = t["flags"].to_string();
            let Ok(sk) = &sk else {
                // a seed of the wrong length is rejected by the encoding layer
                if valid {
                    failures.push((t["tcId"].as_u64().unwrap(), "valid seed rejected"));
                }
                continue;
            };
            if !str_of(t, "ctx").is_empty() || flags.contains("Internal") {
                skipped += 1;
                continue;
            }
            keys += 1;
            for p in [
                &RustCryptoProvider as &dyn SignatureProvider,
                &AwsLcProvider,
            ] {
                if p.derive_public_key(sk).unwrap().as_bytes() != expected_pk.as_slice() {
                    failures.push((t["tcId"].as_u64().unwrap(), "public key differs"));
                }
            }
            if valid {
                sigs += 1;
                let (msg, sig) = (hex(str_of(t, "msg")), hex(str_of(t, "sig")));
                for p in [
                    &RustCryptoProvider as &dyn SignatureProvider,
                    &AwsLcProvider,
                ] {
                    if !accepts(p, AlgorithmId::MlDsa65, &expected_pk, &msg, &sig) {
                        failures.push((t["tcId"].as_u64().unwrap(), "vector signature rejected"));
                    }
                }
            }
        }
    }
    println!(
        "ML-DSA-65 seed: {keys} key derivations x2 providers, {sigs} signatures verified x2, {skipped} skipped (context/internal), failures {failures:?}"
    );
    assert!(keys > 50 && failures.is_empty());
}

#[test]
fn wycheproof_mlkem768_keygen_from_seed() {
    let w = json(include_str!(
        "../../../test-vectors/wycheproof/mlkem_768_keygen_seed_test.json"
    ));
    let mut n = 0;
    for g in w["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let sk = SecretKey::from_raw(
                AlgorithmId::MlKem768,
                Zeroizing::new(hex(str_of(t, "seed"))),
            )
            .unwrap();
            let pk = RustCryptoProvider.derive_kem_public_key(&sk).unwrap();
            assert_eq!(
                pk.as_bytes(),
                hex(str_of(t, "ek")).as_slice(),
                "tc {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    println!("ML-KEM-768 keygen from seed: {n} vectors");
    assert_eq!(n, 100);
}

#[test]
fn wycheproof_mlkem768_decapsulation() {
    let w = json(include_str!(
        "../../../test-vectors/wycheproof/mlkem_768_test.json"
    ));
    let (mut ok, mut rejected, mut failures) = (0, 0, Vec::new());
    for g in w["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let id = t["tcId"].as_u64().unwrap();
            let valid = str_of(t, "result") == "valid";
            let outcome = (|| {
                let sk = SecretKey::from_raw(
                    AlgorithmId::MlKem768,
                    Zeroizing::new(hex(str_of(t, "seed"))),
                )
                .ok()?;
                let pk = RustCryptoProvider.derive_kem_public_key(&sk).ok()?;
                let ct = Ciphertext::from_raw(AlgorithmId::MlKem768, hex(str_of(t, "c"))).ok()?;
                let k = RustCryptoProvider.decapsulate(&sk, &ct).ok()?;
                Some((pk, k))
            })();
            match (outcome, valid) {
                (Some((pk, k)), true) => {
                    let ek = str_of(t, "ek");
                    if (!ek.is_empty() && pk.as_bytes() != hex(ek).as_slice())
                        || k.expose_secret() != hex(str_of(t, "K")).as_slice()
                    {
                        failures.push((id, "wrong key or shared secret", t["flags"].clone()));
                    }
                    ok += 1;
                }
                (None, false) => rejected += 1,
                (Some((_, k)), false) => {
                    // an "invalid" vector that decapsulates must not yield the listed secret
                    if !str_of(t, "K").is_empty()
                        && k.expose_secret() == hex(str_of(t, "K")).as_slice()
                    {
                        failures.push((
                            id,
                            "invalid vector accepted with its secret",
                            t["flags"].clone(),
                        ));
                    } else {
                        failures.push((id, "invalid vector not rejected", t["flags"].clone()));
                    }
                }
                (None, true) => failures.push((id, "valid vector failed", t["flags"].clone())),
            }
        }
    }
    println!(
        "ML-KEM-768 decapsulation: {ok} valid, {rejected} invalid rejected, failures {failures:?}"
    );
    assert!(failures.is_empty());
}

#[test]
fn wycheproof_mlkem768_encapsulation_key_checks() {
    // Encapsulation randomness cannot be injected through the provider API, so only the
    // FIPS 203 input check on the encapsulation key is tested: invalid keys must be refused.
    let w = json(include_str!(
        "../../../test-vectors/wycheproof/mlkem_768_encaps_test.json"
    ));
    let (mut valid, mut invalid, mut failures) = (0, 0, Vec::new());
    for g in w["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let ok = PublicKey::from_raw(AlgorithmId::MlKem768, hex(str_of(t, "ek")))
                .ok()
                .is_some_and(|pk| RustCryptoProvider.encapsulate(&pk).is_ok());
            match (str_of(t, "result"), ok) {
                ("valid", true) => valid += 1,
                ("invalid", false) => invalid += 1,
                _ => failures.push((t["tcId"].as_u64().unwrap(), t["flags"].clone())),
            }
        }
    }
    println!(
        "ML-KEM-768 encapsulation keys: {valid} accepted, {invalid} refused, failures {failures:?}"
    );
    assert!(failures.is_empty());
}

#[test]
fn acvp_slhdsa_keygen() {
    let v = json(include_str!(
        "../../../test-vectors/acvp/slh-dsa-sha2-192-keygen.json"
    ));
    let mut n = 0;
    for g in v["testGroups"].as_array().unwrap() {
        let alg = match str_of(g, "parameterSet") {
            "SLH-DSA-SHA2-192s" => AlgorithmId::SlhDsaSha2_192s,
            "SLH-DSA-SHA2-192f" => AlgorithmId::SlhDsaSha2_192f,
            other => panic!("unexpected {other}"),
        };
        for t in g["tests"].as_array().unwrap() {
            // FIPS 205 sk = SK.seed || SK.prf || PK.seed || PK.root (QORION's SLH-DSA secret form)
            let sk_bytes = hex(str_of(t, "sk"));
            let mut prefix = hex(str_of(t, "skSeed"));
            prefix.extend(hex(str_of(t, "skPrf")));
            prefix.extend(hex(str_of(t, "pkSeed")));
            assert!(sk_bytes.starts_with(&prefix), "tc {}", t["tcId"]);
            let sk = SecretKey::from_raw(alg, Zeroizing::new(sk_bytes)).unwrap();
            let pk = RustCryptoProvider.derive_public_key(&sk).unwrap();
            assert_eq!(
                pk.as_bytes(),
                hex(str_of(t, "pk")).as_slice(),
                "tc {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    println!("SLH-DSA keyGen: {n} vectors");
    assert_eq!(n, 20);
}

#[test]
fn acvp_slhdsa_sigver_empty_context() {
    let v = json(include_str!(
        "../../../test-vectors/acvp/slh-dsa-sha2-192-sigver.json"
    ));
    let (mut run, mut skipped) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let alg = if str_of(g, "parameterSet") == "SLH-DSA-SHA2-192s" {
            AlgorithmId::SlhDsaSha2_192s
        } else {
            AlgorithmId::SlhDsaSha2_192f
        };
        for t in g["tests"].as_array().unwrap() {
            if !str_of(t, "context").is_empty() {
                skipped += 1;
                continue;
            }
            run += 1;
            let got = accepts(
                &RustCryptoProvider,
                alg,
                &hex(str_of(t, "pk")),
                &hex(str_of(t, "message")),
                &hex(str_of(t, "signature")),
            );
            assert_eq!(got, t["testPassed"].as_bool().unwrap(), "tc {}", t["tcId"]);
        }
    }
    println!(
        "SLH-DSA sigVer through the provider: {run} run, {skipped} with a context (run against the implementation in the RustCrypto provider tests)"
    );
    assert!(run >= 2);
}
