//! The fixed state used by the `state_proof` target and its seeds: 64 present accounts and 16
//! absent ids. Keys are fixed byte strings (Ed25519 public keys are only length-checked when a
//! `PolicyPublicKey` is built), so the fixture is the same in every process.
use qorion_crypto::{AlgorithmId, PolicyPublicKey, PublicKey, SignaturePolicy};
use qorion_primitives::{AccountId, Amount, Nonce};
use qorion_state::{Account, Overlay, State};

pub const PRESENT: usize = 64;
pub const ABSENT: usize = 16;

pub struct Fixture {
    pub state: State,
    /// Present accounts first (`PRESENT`), then absent ones (`ABSENT`), with an account value.
    pub queries: Vec<(AccountId, Account)>,
}

pub fn fixture() -> Fixture {
    let queries: Vec<(AccountId, Account)> = (0..PRESENT + ABSENT)
        .map(|i| {
            let raw = vec![i as u8 ^ 0x5a; 32];
            let pk = PolicyPublicKey::new(
                SignaturePolicy::Ed25519,
                vec![PublicKey::from_raw(AlgorithmId::Ed25519, raw).expect("32 bytes")],
            )
            .expect("policy key");
            let mut a = Account::new(pk.clone(), Amount(i as u128 * 7));
            a.nonce = Nonce(i as u64);
            (AccountId::of(&pk), a)
        })
        .collect();
    let mut state = State::new();
    let mut o = Overlay::new(&state);
    for (id, a) in &queries[..PRESENT] {
        o.put(*id, a.clone());
    }
    let ch = o.into_changes();
    state.apply(ch);
    Fixture { state, queries }
}
