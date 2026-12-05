//! State proofs (RFC-0004 §5): decoding never panics, decoding is canonical, and no proof
//! verifies a false claim against the fixture's root: a present account cannot be shown absent
//! or with other values, and an absent id cannot be shown present.
//!
//! Input: one selector byte (which fixture id to query), then a `StateProof` encoding.
#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use qorion_codec::{decode_exact, encode_to_vec};
use qorion_primitives::Amount;
use qorion_state::{StateProof, verify_proof};

#[path = "../src/state_fixture.rs"]
mod state_fixture;

static FIXTURE: LazyLock<state_fixture::Fixture> = LazyLock::new(state_fixture::fixture);

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let Ok(proof) = decode_exact::<StateProof>(rest) else {
        return;
    };
    assert_eq!(encode_to_vec(&proof).expect("encode"), rest, "non-canonical");
    let f = &*FIXTURE;
    let root = f.state.root();
    let i = usize::from(sel) % f.queries.len();
    let (id, account) = &f.queries[i];
    if i < state_fixture::PRESENT {
        assert!(!verify_proof(&root, id, None, &proof), "present id shown absent");
        let mut other = account.clone();
        other.balance = Amount(other.balance.0 ^ 1);
        assert!(!verify_proof(&root, id, Some(&other), &proof), "wrong value accepted");
        // another present account's value under this id
        let (_, neighbour) = &f.queries[(i + 1) % state_fixture::PRESENT];
        assert!(!verify_proof(&root, id, Some(neighbour), &proof), "wrong key accepted");
    } else {
        assert!(!verify_proof(&root, id, Some(account), &proof), "absent id shown present");
    }
    // the genuine proof always verifies the true claim
    let truth = f.state.get(id);
    assert!(verify_proof(&root, id, truth, &f.state.prove(id)));
});
