//! Seed corpora: valid encodings of every object type, so that coverage-guided fuzzing starts
//! from deep inside the decoders instead of having to discover exact lengths and tags.
use std::path::Path;

use qorion_codec::encode_to_vec;
use qorion_crypto::{PolicySecretKey, PolicySigner, SignaturePolicy};
use qorion_crypto_provider_rust::RustCryptoProvider;
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_transaction::{Payload, TX_VERSION, TransactionBody};

fn put(dir: &str, name: &str, bytes: &[u8]) {
    let d = Path::new("corpus").join(dir);
    std::fs::create_dir_all(&d).expect("mkdir");
    std::fs::write(d.join(name), bytes).expect("write");
}

fn main() {
    let p = RustCryptoProvider;
    for policy in SignaturePolicy::ALL {
        let (sk, pk) = PolicySecretKey::generate(&p, policy).expect("keygen");
        let signer = PolicySigner::new(&p, &sk, &pk).expect("signer");
        let name = policy.name().replace('+', "_");
        let mut body = TransactionBody {
            version: TX_VERSION,
            chain_id: ChainId(1),
            sender: AccountId::of(&pk),
            policy,
            nonce: Nonce(0),
            valid_until: Height(10),
            payload: Payload::Transfer {
                recipient: AccountId([7; 32]),
                amount: Amount(1),
            },
        };
        let tx = body.clone().sign(&signer).expect("sign");
        put(
            "signed_transaction",
            &format!("transfer_{name}"),
            &tx.to_bytes().expect("enc"),
        );
        put(
            "transaction_body",
            &format!("transfer_{name}"),
            &encode_to_vec(&body).expect("enc"),
        );
        body.payload = Payload::CreateAccount {
            public_key: pk.clone(),
        };
        let tx2 = body.clone().sign(&signer).expect("sign");
        put(
            "signed_transaction",
            &format!("create_{name}"),
            &tx2.to_bytes().expect("enc"),
        );
        put(
            "transaction_body",
            &format!("create_{name}"),
            &encode_to_vec(&body).expect("enc"),
        );
        let objects = [
            (0u8, pk.keys()[0].encode().expect("enc")),
            (1, tx.envelope.signatures()[0].encode().expect("enc")),
            (2, pk.encode().expect("enc")),
            (3, tx.envelope.encode().expect("enc")),
        ];
        for (sel, enc) in objects {
            let mut v = vec![sel];
            v.extend(enc);
            put("crypto_objects", &format!("{sel}_{name}"), &v);
        }
        if policy == SignaturePolicy::Ed25519 {
            use qorion_crypto::SignatureProvider as _;
            let raw = p
                .signer(&sk.keys()[0])
                .expect("signer")
                .sign(b"m")
                .expect("sign");
            let mut v = pk.keys()[0].as_bytes().to_vec();
            v.extend_from_slice(raw.as_bytes());
            v.extend_from_slice(b"m");
            put("ed25519_agreement", "valid_raw_signature", &v);
        }
    }
    println!("seed corpora written to fuzz/corpus/");
}
