//! Canonicality of the cryptographic object encodings (docs/protocol/encoding.md). The first
//! byte selects the object type; the rest is the candidate encoding.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qorion_crypto::{PolicyPublicKey, PublicKey, Signature, SignatureEnvelope};

fuzz_target!(|data: &[u8]| {
    let Some((&sel, b)) = data.split_first() else {
        return;
    };
    let again = match sel % 4 {
        0 => PublicKey::decode(b).ok().map(|x| x.encode()),
        1 => Signature::decode(b).ok().map(|x| x.encode()),
        2 => PolicyPublicKey::decode(b).ok().map(|x| x.encode()),
        _ => SignatureEnvelope::decode(b).ok().map(|x| x.encode()),
    };
    if let Some(e) = again {
        assert_eq!(e.expect("re-encode"), b, "non-canonical encoding accepted");
    }
});
