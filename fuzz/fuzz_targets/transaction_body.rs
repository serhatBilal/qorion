//! Canonicality of `TransactionBody`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qorion_codec::{decode_exact, encode_to_vec};
use qorion_transaction::TransactionBody;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = decode_exact::<TransactionBody>(data) {
        assert_eq!(
            encode_to_vec(&b).expect("re-encode"),
            data,
            "non-canonical encoding accepted"
        );
    }
});
