//! RFC-0002 behaviour: encoding, signing, validation, replay and downgrade resistance.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use qorion_codec::{decode_exact, encode_to_vec, fuzzing};
use qorion_crypto::{
    PolicyPublicKey, PolicySecretKey, PolicySigner, SignatureEnvelope, SignaturePolicy,
};
use qorion_crypto_provider_rust::RustCryptoProvider;
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_transaction::{
    AccountContext, MAX_ENVELOPE_BYTES, MAX_POLICY_PUBLIC_KEY_BYTES, Payload, SignedTransaction,
    TX_VERSION, TransactionBody, TxError, ValidationConfig, check_context, verify_signed,
};

const P: RustCryptoProvider = RustCryptoProvider;
const CHAIN: ChainId = ChainId(7);
const CFG: ValidationConfig = ValidationConfig {
    chain_id: CHAIN,
    allow_experimental: true,
};

struct Account {
    signer: PolicySigner,
}

impl Account {
    fn new(policy: SignaturePolicy) -> Self {
        let (sk, pk) = PolicySecretKey::generate(&P, policy).unwrap();
        Self {
            signer: PolicySigner::new(&P, &sk, &pk).unwrap(),
        }
    }
    fn pk(&self) -> &PolicyPublicKey {
        self.signer.public_key()
    }
    fn id(&self) -> AccountId {
        AccountId::of(self.pk())
    }
    fn transfer(&self, to: AccountId, nonce: u64) -> TransactionBody {
        TransactionBody {
            version: TX_VERSION,
            chain_id: CHAIN,
            sender: self.id(),
            policy: self.pk().policy(),
            nonce: Nonce(nonce),
            valid_until: Height(100),
            payload: Payload::Transfer {
                recipient: to,
                amount: Amount(5),
            },
        }
    }
}

#[test]
fn transfer_body_layout() {
    let a = Account::new(SignaturePolicy::Ed25519);
    let body = a.transfer(AccountId([0xbb; 32]), 0x0102);
    let b = body.to_bytes().unwrap();
    // 2 version + 8 chain + 32 sender + 2 policy + 8 nonce + 8 valid_until + 2 tag + 32 + 16
    assert_eq!(b.len(), 110);
    assert_eq!(&b[0..2], &[0, 1]);
    assert_eq!(&b[2..10], &7u64.to_be_bytes());
    assert_eq!(&b[10..42], &a.id().0);
    assert_eq!(&b[42..44], &SignaturePolicy::Ed25519.to_u16().to_be_bytes());
    assert_eq!(&b[44..52], &0x0102u64.to_be_bytes());
    assert_eq!(&b[52..60], &100u64.to_be_bytes());
    assert_eq!(&b[60..62], &[0, 1]);
    assert_eq!(&b[62..94], &[0xbb; 32]);
    assert_eq!(&b[94..110], &5u128.to_be_bytes());
    assert_eq!(decode_exact::<TransactionBody>(&b).unwrap(), body);
}

#[test]
fn bounds_cover_every_registered_policy() {
    for policy in SignaturePolicy::ALL {
        let a = Account::new(policy);
        let env = a.signer.sign(b"x").unwrap().encode().unwrap();
        assert!(env.len() <= MAX_ENVELOPE_BYTES, "{policy:?}: {}", env.len());
        assert!(a.pk().encode().unwrap().len() <= MAX_POLICY_PUBLIC_KEY_BYTES);
    }
}

#[test]
fn sign_encode_decode_verify_for_each_policy() {
    for policy in SignaturePolicy::ALL {
        let (a, b) = (Account::new(policy), Account::new(SignaturePolicy::MlDsa65));
        let tx = a.transfer(b.id(), 0).sign(&a.signer).unwrap();
        let bytes = tx.to_bytes().unwrap();
        let back = SignedTransaction::from_bytes(&bytes).unwrap();
        assert_eq!(back, tx);
        let id = verify_signed(&P, &CFG, &back, a.pk()).unwrap();
        assert_eq!(id, tx.body.id().unwrap());
        check_context(
            &back,
            &AccountContext {
                next_nonce: Nonce(0),
                height: Height(1),
            },
        )
        .unwrap();
    }
}

#[test]
fn create_account_round_trip() {
    let (a, newbie) = (
        Account::new(SignaturePolicy::MlDsa65),
        Account::new(SignaturePolicy::HybridEd25519MlDsa65),
    );
    let mut body = a.transfer(AccountId::default(), 0);
    body.payload = Payload::CreateAccount {
        public_key: newbie.pk().clone(),
    };
    let tx = body.sign(&a.signer).unwrap();
    let back = SignedTransaction::from_bytes(&tx.to_bytes().unwrap()).unwrap();
    verify_signed(&P, &CFG, &back, a.pk()).unwrap();
    let strict = ValidationConfig {
        allow_experimental: false,
        ..CFG
    };
    assert_eq!(
        verify_signed(&P, &strict, &back, a.pk()),
        Err(TxError::ExperimentalPolicy)
    );
}

#[test]
fn replay_on_another_chain_fails() {
    let (a, b) = (
        Account::new(SignaturePolicy::MlDsa65),
        Account::new(SignaturePolicy::MlDsa65),
    );
    let tx = a.transfer(b.id(), 0).sign(&a.signer).unwrap();
    let other = ValidationConfig {
        chain_id: ChainId(8),
        ..CFG
    };
    assert_eq!(
        verify_signed(&P, &other, &tx, a.pk()),
        Err(TxError::WrongChain)
    );
    // rewriting the chain id breaks the signature
    let mut forged = tx.clone();
    forged.body.chain_id = ChainId(8);
    assert!(matches!(
        verify_signed(&P, &other, &forged, a.pk()),
        Err(TxError::Crypto(_))
    ));
}

#[test]
fn replay_on_the_same_chain_is_stopped_by_the_nonce() {
    let (a, b) = (
        Account::new(SignaturePolicy::MlDsa65),
        Account::new(SignaturePolicy::MlDsa65),
    );
    let tx = a.transfer(b.id(), 3).sign(&a.signer).unwrap();
    let at = |n: u64, h: u64| AccountContext {
        next_nonce: Nonce(n),
        height: Height(h),
    };
    check_context(&tx, &at(3, 10)).unwrap();
    // after inclusion the account's next nonce is 4: the same transaction is rejected
    assert_eq!(
        check_context(&tx, &at(4, 11)),
        Err(TxError::NonceMismatch {
            expected: Nonce(4),
            found: Nonce(3)
        })
    );
    // a gap is rejected too
    assert!(check_context(&tx, &at(2, 10)).is_err());
    // validity window: valid at height 100, expired at 101
    check_context(&tx, &at(3, 100)).unwrap();
    assert_eq!(
        check_context(&tx, &at(3, 101)),
        Err(TxError::Expired {
            valid_until: Height(100),
            height: Height(101)
        })
    );
}

#[test]
fn every_body_field_is_signed() {
    let (a, b) = (
        Account::new(SignaturePolicy::Ed25519),
        Account::new(SignaturePolicy::Ed25519),
    );
    let tx = a.transfer(b.id(), 0).sign(&a.signer).unwrap();
    type Edit<'a> = Box<dyn Fn(&mut TransactionBody) + 'a>;
    let edits: Vec<Edit> = vec![
        Box::new(|x| x.nonce = Nonce(1)),
        Box::new(|x| x.valid_until = Height(1000)),
        Box::new(|x| {
            x.payload = Payload::Transfer {
                recipient: AccountId([1; 32]),
                amount: Amount(5),
            }
        }),
        Box::new(|x| {
            x.payload = Payload::Transfer {
                recipient: b.id(),
                amount: Amount(6),
            }
        }),
    ];
    for edit in edits {
        let mut t = tx.clone();
        edit(&mut t.body);
        assert!(matches!(
            verify_signed(&P, &CFG, &t, a.pk()),
            Err(TxError::Crypto(_))
        ));
    }
}

#[test]
fn signatures_do_not_move_between_transactions_or_accounts() {
    let (a, b) = (
        Account::new(SignaturePolicy::MlDsa65),
        Account::new(SignaturePolicy::MlDsa65),
    );
    let t1 = a.transfer(b.id(), 0).sign(&a.signer).unwrap();
    let t2 = a.transfer(b.id(), 1).sign(&a.signer).unwrap();
    let swapped = SignedTransaction {
        body: t2.body.clone(),
        envelope: t1.envelope.clone(),
    };
    assert!(matches!(
        verify_signed(&P, &CFG, &swapped, a.pk()),
        Err(TxError::Crypto(_))
    ));
    // b's key does not verify a's transaction (each component signature is bound to the
    // commitment of the key that made it)
    assert!(matches!(
        verify_signed(&P, &CFG, &t1, b.pk()),
        Err(TxError::Crypto(_))
    ));
    // b signs a body naming a as the sender: the verifier uses a's registered key
    let by_b = a.transfer(b.id(), 0).sign(&b.signer).unwrap();
    assert!(matches!(
        verify_signed(&P, &CFG, &by_b, a.pk()),
        Err(TxError::Crypto(_))
    ));
}

#[test]
fn policy_downgrade_fails() {
    // A hybrid account. An attacker who can forge Ed25519 (the quantum threat) presents the
    // hybrid account's transaction with only an Ed25519 signature and policy Ed25519.
    let h = Account::new(SignaturePolicy::HybridEd25519MlDsa65);
    let dest = Account::new(SignaturePolicy::Ed25519);
    let tx = h.transfer(dest.id(), 0).sign(&h.signer).unwrap();
    let ed_sig = tx.envelope.signatures()[0].clone();
    let mut down = tx.clone();
    down.body.policy = SignaturePolicy::Ed25519;
    down.envelope = SignatureEnvelope::new(SignaturePolicy::Ed25519, vec![ed_sig]).unwrap();
    // verified against the account's registered key: the policies disagree
    assert_eq!(
        verify_signed(&P, &CFG, &down, h.pk()),
        Err(TxError::PolicyMismatch)
    );
    // verified against an Ed25519-only key made of the same Ed25519 public key: that is a
    // different account (the commitment covers the policy)
    let ed_only =
        PolicyPublicKey::new(SignaturePolicy::Ed25519, vec![h.pk().keys()[0].clone()]).unwrap();
    // is a different account (the commitment covers the policy), so state never returns it
    // for h; even if a buggy caller passed it, the signature is bound to the hybrid key's
    // commitment and fails
    assert_ne!(AccountId::of(&ed_only), h.id());
    assert!(matches!(
        verify_signed(&P, &CFG, &down, &ed_only),
        Err(TxError::Crypto(_))
    ));
    // and the original envelope with one component removed does not decode as hybrid
    assert!(
        SignatureEnvelope::new(
            SignaturePolicy::HybridEd25519MlDsa65,
            vec![tx.envelope.signatures()[1].clone()]
        )
        .is_err()
    );
}

#[test]
fn stateless_rules() {
    let (a, b) = (
        Account::new(SignaturePolicy::Ed25519),
        Account::new(SignaturePolicy::Ed25519),
    );
    let sign = |f: &dyn Fn(&mut TransactionBody)| {
        let mut body = a.transfer(b.id(), 0);
        f(&mut body);
        body.sign(&a.signer).unwrap()
    };
    let zero = sign(&|x| {
        x.payload = Payload::Transfer {
            recipient: b.id(),
            amount: Amount(0),
        }
    });
    assert_eq!(
        verify_signed(&P, &CFG, &zero, a.pk()),
        Err(TxError::ZeroAmount)
    );
    let own = a.id();
    let selfpay = sign(&|x| {
        x.payload = Payload::Transfer {
            recipient: own,
            amount: Amount(1),
        }
    });
    assert_eq!(
        verify_signed(&P, &CFG, &selfpay, a.pk()),
        Err(TxError::SelfReference)
    );
    let v2 = sign(&|x| x.version = 2);
    assert_eq!(
        verify_signed(&P, &CFG, &v2, a.pk()),
        Err(TxError::UnsupportedVersion(2))
    );
    // and an unknown version does not decode at all
    assert!(SignedTransaction::from_bytes(&v2.to_bytes().unwrap()).is_err());
    // rotation to the registered key itself, and an experimental key where not allowed
    let same = sign(&|x| {
        x.payload = Payload::RotateKey {
            new_key: a.pk().clone(),
        }
    });
    assert_eq!(
        verify_signed(&P, &CFG, &same, a.pk()),
        Err(TxError::SelfReference)
    );
    let hybrid = Account::new(SignaturePolicy::HybridEd25519MlDsa65);
    let exp = sign(&|x| {
        x.payload = Payload::RotateKey {
            new_key: hybrid.pk().clone(),
        }
    });
    let strict = ValidationConfig {
        allow_experimental: false,
        ..CFG
    };
    assert_eq!(
        verify_signed(&P, &strict, &exp, a.pk()),
        Err(TxError::ExperimentalPolicy)
    );
    assert!(verify_signed(&P, &CFG, &exp, a.pk()).is_ok());
}

#[test]
fn tx_id_excludes_the_signature_and_leaf_includes_it() {
    let (a, b) = (
        Account::new(SignaturePolicy::MlDsa65),
        Account::new(SignaturePolicy::MlDsa65),
    );
    let body = a.transfer(b.id(), 0);
    let (t1, t2) = (
        body.clone().sign(&a.signer).unwrap(),
        body.sign(&a.signer).unwrap(),
    );
    assert_ne!(t1.envelope, t2.envelope, "ML-DSA signing is hedged");
    assert_eq!(t1.body.id().unwrap(), t2.body.id().unwrap());
    assert_ne!(t1.leaf_hash().unwrap(), t2.leaf_hash().unwrap());
}

#[test]
fn canonical_under_random_and_mutated_inputs() {
    let (a, b) = (
        Account::new(SignaturePolicy::Ed25519),
        Account::new(SignaturePolicy::HybridEd25519MlDsa65),
    );
    let t = a.transfer(b.id(), 9).sign(&a.signer).unwrap();
    let mut cbody = b.transfer(a.id(), 1);
    cbody.payload = Payload::CreateAccount {
        public_key: a.pk().clone(),
    };
    let c = cbody.sign(&b.signer).unwrap();
    let bodies = vec![
        encode_to_vec(&t.body).unwrap(),
        encode_to_vec(&c.body).unwrap(),
    ];
    fuzzing::run::<TransactionBody>(11, &bodies, 20_000, 200, 20_000);
    let signed = vec![t.to_bytes().unwrap(), c.to_bytes().unwrap()];
    fuzzing::run::<SignedTransaction>(12, &signed, 5_000, 400, 20_000);
}

#[test]
fn no_mutation_of_a_signed_transaction_verifies() {
    // Non-malleability: any byte-level change that still decodes is a different transaction,
    // and none of them verifies under the sender's key (Ed25519 strict verification, ML-DSA).
    for policy in [
        SignaturePolicy::Ed25519,
        SignaturePolicy::HybridEd25519MlDsa65,
    ] {
        let (a, b) = (Account::new(policy), Account::new(SignaturePolicy::MlDsa65));
        let tx = a.transfer(b.id(), 0).sign(&a.signer).unwrap();
        let bytes = tx.to_bytes().unwrap();
        let mut rng = fuzzing::Rng::new(13);
        let (mut decoded, mut tried) = (0, 0);
        for _ in 0..3_000 {
            let m = fuzzing::mutate(&mut rng, &bytes);
            if m == bytes {
                continue; // a mutation can rewrite a byte with its own value
            }
            tried += 1;
            if let Ok(t) = SignedTransaction::from_bytes(&m) {
                decoded += 1;
                assert_ne!(
                    t, tx,
                    "a different encoding decoded to the same transaction"
                );
                assert!(
                    verify_signed(&P, &CFG, &t, a.pk()).is_err(),
                    "mutated transaction verified"
                );
            }
        }
        assert!(decoded > 0 && tried > 2_900);
    }
}

#[test]
fn encoded_sizes() {
    // Sizes quoted in RFC-0002 §5 (bytes): (policy, signed transfer, policy public key)
    let expected = [
        (SignaturePolicy::Ed25519, 191, 45),
        (SignaturePolicy::MlDsa65, 3_436, 1_965),
        (SignaturePolicy::SlhDsaSha2_192s, 16_351, 61),
        (SignaturePolicy::SlhDsaSha2_192f, 35_791, 61),
        (SignaturePolicy::HybridEd25519MlDsa65, 3_508, 2_005),
    ];
    for (policy, signed, pk) in expected {
        let a = Account::new(policy);
        let tx = a.transfer(AccountId([1; 32]), 0).sign(&a.signer).unwrap();
        assert_eq!(tx.to_bytes().unwrap().len(), signed, "{policy:?}");
        assert_eq!(a.pk().encode().unwrap().len(), pk, "{policy:?}");
        // CreateAccount body = 62 fixed bytes + 4-byte length + policy public key
        let mut body = a.transfer(AccountId::default(), 0);
        body.payload = Payload::CreateAccount {
            public_key: a.pk().clone(),
        };
        assert_eq!(body.to_bytes().unwrap().len(), 66 + pk);
    }
}
