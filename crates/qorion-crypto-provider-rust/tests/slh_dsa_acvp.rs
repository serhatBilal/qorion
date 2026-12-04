//! NIST ACVP SLH-DSA-SHA2-192s/192f sigVer vectors (external interface, pure mode) against the
//! `slh-dsa` implementation the provider uses, including vectors with a non-empty context
//! string, which QORION's interface does not expose (it always uses the empty context).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    missing_docs
)]

use slh_dsa::{ParameterSet, Sha2_192f, Sha2_192s, Signature, VerifyingKey};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn verify<P: ParameterSet>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::<P>::try_from(pk),
        Signature::<P>::try_from(sig),
    ) else {
        return false;
    };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

#[test]
fn acvp_sigver_with_context() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/acvp/slh-dsa-sha2-192-sigver.json"
    ))
    .unwrap();
    let (mut n, mut passed) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let set = g["parameterSet"].as_str().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let s = |k: &str| hex(t[k].as_str().unwrap_or(""));
            let (pk, msg, ctx, sig) = (s("pk"), s("message"), s("context"), s("signature"));
            let got = match set {
                "SLH-DSA-SHA2-192s" => verify::<Sha2_192s>(&pk, &msg, &ctx, &sig),
                "SLH-DSA-SHA2-192f" => verify::<Sha2_192f>(&pk, &msg, &ctx, &sig),
                other => panic!("unexpected {other}"),
            };
            let want = t["testPassed"].as_bool().unwrap();
            assert_eq!(got, want, "{set} tc {}", t["tcId"]);
            n += 1;
            passed += usize::from(want);
        }
    }
    println!("SLH-DSA ACVP sigVer: {n} vectors ({passed} valid) agree with the expected results");
    assert_eq!(n, 28);
}
