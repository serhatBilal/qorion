//! Canonicality of the M2 encodings. The first byte selects the type: 0 `Block`, 1 `Genesis`,
//! 2 `State` snapshot, 3 `Account`; the rest is the candidate encoding.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qorion_block::Block;
use qorion_codec::{Decode, Encode, decode_exact, encode_to_vec};
use qorion_runtime::Genesis;
use qorion_state::{Account, State};

fn canonical<T: Decode + Encode>(b: &[u8]) {
    if let Ok(v) = decode_exact::<T>(b) {
        assert_eq!(
            encode_to_vec(&v).expect("re-encode"),
            b,
            "non-canonical encoding accepted"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 4 {
        0 => canonical::<Block>(rest),
        1 => canonical::<Genesis>(rest),
        2 => canonical::<State>(rest),
        _ => canonical::<Account>(rest),
    }
});
