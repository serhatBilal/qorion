//! Seed corpora: valid encodings of every object type, so that coverage-guided fuzzing starts
//! from deep inside the decoders instead of having to discover exact lengths and tags.
use std::path::Path;

#[path = "state_fixture.rs"]
mod state_fixture;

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
        let (_, other) = PolicySecretKey::generate(&p, SignaturePolicy::MlDsa65).expect("keygen");
        body.payload = Payload::RotateKey { new_key: other };
        let tx3 = body.clone().sign(&signer).expect("sign");
        put(
            "signed_transaction",
            &format!("rotate_{name}"),
            &tx3.to_bytes().expect("enc"),
        );
        put(
            "transaction_body",
            &format!("rotate_{name}"),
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
    chain_seeds(&p);
    state_proof_seeds();
    println!("seed corpora written to fuzz/corpus/");
}

/// A genesis configuration, a block with one transaction of each type, and the resulting
/// state snapshot and an account, each prefixed by its `chain_objects` selector byte.
fn chain_seeds(p: &RustCryptoProvider) {
    use qorion_runtime::{ChainParams, Genesis, GenesisAccount, build_block, genesis};
    let user = |policy| {
        let (sk, pk) = PolicySecretKey::generate(p, policy).expect("keygen");
        PolicySigner::new(p, &sk, &pk).expect("signer")
    };
    let (alice, bob, carol, next) = (
        user(SignaturePolicy::Ed25519),
        user(SignaturePolicy::MlDsa65),
        user(SignaturePolicy::Ed25519),
        user(SignaturePolicy::MlDsa65),
    );
    let params = ChainParams {
        chain_id: ChainId(1),
        allow_experimental: true,
        max_block_bytes: 1 << 20,
    };
    let g = Genesis {
        params,
        accounts: vec![
            GenesisAccount {
                key: alice.public_key().clone(),
                balance: Amount(100),
            },
            GenesisAccount {
                key: bob.public_key().clone(),
                balance: Amount(5),
            },
        ],
    };
    let (gblock, state) = genesis(p, &g).expect("genesis");
    let tx = |nonce: u64, payload: Payload| {
        TransactionBody {
            version: TX_VERSION,
            chain_id: ChainId(1),
            sender: AccountId::of(alice.public_key()),
            policy: SignaturePolicy::Ed25519,
            nonce: Nonce(nonce),
            valid_until: Height(10),
            payload,
        }
        .sign(&alice)
        .expect("sign")
    };
    let txs = [
        tx(
            0,
            Payload::Transfer {
                recipient: AccountId::of(bob.public_key()),
                amount: Amount(1),
            },
        ),
        tx(
            1,
            Payload::CreateAccount {
                public_key: carol.public_key().clone(),
            },
        ),
        tx(
            2,
            Payload::RotateKey {
                new_key: next.public_key().clone(),
            },
        ),
    ];
    let built = build_block(p, &params, &state, &gblock.header, txs).expect("build");
    assert!(built.rejected.is_empty());
    let mut after = state.clone();
    after.apply(built.changes);
    let with = |sel: u8, enc: Vec<u8>| {
        let mut v = vec![sel];
        v.extend(enc);
        v
    };
    put(
        "chain_objects",
        "block",
        &with(0, encode_to_vec(&built.block).expect("enc")),
    );
    put(
        "chain_objects",
        "genesis_block",
        &with(0, encode_to_vec(&gblock).expect("enc")),
    );
    put(
        "chain_objects",
        "genesis",
        &with(1, encode_to_vec(&g).expect("enc")),
    );
    put(
        "chain_objects",
        "state",
        &with(2, encode_to_vec(&after).expect("enc")),
    );
    let (_, acct) = after.iter().next().expect("account");
    put(
        "chain_objects",
        "account",
        &with(3, encode_to_vec(acct).expect("enc")),
    );
}

/// A genuine proof for every fixture id (membership and non-membership), each prefixed by the
/// `state_proof` selector byte of its id.
fn state_proof_seeds() {
    let f = state_fixture::fixture();
    for (i, (id, _)) in f.queries.iter().enumerate() {
        let mut v = vec![i as u8];
        v.extend_from_slice(&encode_to_vec(&f.state.prove(id)).expect("encode"));
        put("state_proof", &format!("proof_{i:02}"), &v);
    }
}
