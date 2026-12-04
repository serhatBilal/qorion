//! Canonicality of `SignedTransaction`: decoding never panics, and an accepted input
//! re-encodes to exactly the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qorion_transaction::SignedTransaction;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = SignedTransaction::from_bytes(data) {
        assert_eq!(
            tx.to_bytes().expect("re-encode"),
            data,
            "non-canonical encoding accepted"
        );
        let _ = tx.body.id();
        let _ = tx.leaf_hash();
    }
});
