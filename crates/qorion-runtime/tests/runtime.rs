//! State transition tests (RFC-0003): genesis, execution rules, block validity, atomicity,
//! key rotation, replay, determinism across providers, and a randomized invariant test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    missing_docs
)]

use qorion_block::{Block, BlockHeader};
use qorion_codec::fuzzing::Rng;
use qorion_codec::{decode_exact, encode_to_vec};
use qorion_crypto::{
    AlgorithmId, CryptoError, PolicyPublicKey, PolicySecretKey, PolicySigner, PublicKey,
    SignaturePolicy,
};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;
use qorion_hashing::Hash32;
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_runtime::{
    ChainParams, Genesis, GenesisAccount, RuntimeError, TxRejection, apply_block, build_block,
    execute_block, genesis,
};
use qorion_state::State;
use qorion_transaction::{Payload, SignedTransaction, TX_VERSION, TransactionBody, TxError};

const P: RustCryptoProvider = RustCryptoProvider;
const PARAMS: ChainParams = ChainParams {
    chain_id: ChainId(9),
    allow_experimental: true,
    max_block_bytes: 1 << 20,
};

/// A key holder. `id` is fixed at creation; `signer` changes on rotation.
struct User {
    id: AccountId,
    signer: PolicySigner,
}

impl User {
    fn new(policy: SignaturePolicy) -> Self {
        let signer = signer(policy);
        Self {
            id: AccountId::of(signer.public_key()),
            signer,
        }
    }
    fn pk(&self) -> &PolicyPublicKey {
        self.signer.public_key()
    }
    fn tx(&self, nonce: u64, payload: Payload) -> SignedTransaction {
        TransactionBody {
            version: TX_VERSION,
            chain_id: PARAMS.chain_id,
            sender: self.id,
            policy: self.pk().policy(),
            nonce: Nonce(nonce),
            valid_until: Height(1000),
            payload,
        }
        .sign(&self.signer)
        .unwrap()
    }
    fn pay(&self, nonce: u64, to: &User, amount: u128) -> SignedTransaction {
        self.tx(
            nonce,
            Payload::Transfer {
                recipient: to.id,
                amount: Amount(amount),
            },
        )
    }
    fn create(&self, nonce: u64, key: &PolicyPublicKey) -> SignedTransaction {
        self.tx(
            nonce,
            Payload::CreateAccount {
                public_key: key.clone(),
            },
        )
    }
}

fn signer(policy: SignaturePolicy) -> PolicySigner {
    let (sk, pk) = PolicySecretKey::generate(&P, policy).unwrap();
    PolicySigner::new(&P, &sk, &pk).unwrap()
}

/// A chain under test: genesis plus applied blocks.
struct Chain {
    params: ChainParams,
    state: State,
    head: BlockHeader,
    blocks: Vec<Block>,
}

impl Chain {
    fn new(params: ChainParams, accounts: &[(&User, u128)]) -> Self {
        let g = Genesis {
            params,
            accounts: accounts
                .iter()
                .map(|(u, b)| GenesisAccount {
                    key: u.pk().clone(),
                    balance: Amount(*b),
                })
                .collect(),
        };
        let (block, state) = genesis(&P, &g).unwrap();
        Self {
            params,
            state,
            head: block.header,
            blocks: vec![block],
        }
    }
    /// Build a block from `txs` (all must be valid) and apply it.
    fn commit(&mut self, txs: Vec<SignedTransaction>) -> Block {
        let n = txs.len();
        let built = build_block(&P, &self.params, &self.state, &self.head, txs).unwrap();
        assert!(
            built.rejected.is_empty(),
            "rejected: {:?}",
            built
                .rejected
                .iter()
                .map(|r| &r.rejection)
                .collect::<Vec<_>>()
        );
        assert_eq!(built.block.txs.len(), n);
        self.apply(&built.block).unwrap();
        built.block
    }
    fn apply(&mut self, block: &Block) -> Result<(), RuntimeError> {
        apply_block(&P, &self.params, &mut self.state, &self.head, block)?;
        // the leaf cache must agree with a full recomputation after every block
        assert_eq!(self.state.root_uncached().unwrap(), block.header.state_root);
        self.head = block.header;
        self.blocks.push(block.clone());
        Ok(())
    }
    /// A block containing exactly `txs`, with correct roots computed as if they were valid
    /// (the state root is taken from executing them; used to test rejection of bad blocks).
    fn forge(&self, txs: Vec<SignedTransaction>, state_root: Hash32) -> Block {
        Block {
            header: BlockHeader {
                version: 1,
                chain_id: self.params.chain_id,
                height: Height(self.head.height.0 + 1),
                parent: self.head.id().unwrap(),
                tx_count: txs.len() as u32,
                tx_root: qorion_block::tx_root(&txs).unwrap(),
                state_root,
            },
            txs,
        }
    }
    fn balance(&self, u: &User) -> u128 {
        self.state.get(&u.id).unwrap().balance.0
    }
    fn nonce(&self, u: &User) -> u64 {
        self.state.get(&u.id).unwrap().nonce.0
    }
}

fn small_order_ed25519_key() -> PolicyPublicKey {
    // speccheck's small-order A (cases 0 and 1)
    let bytes: Vec<u8> = (0..32)
        .map(|i| {
            u8::from_str_radix(
                &"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
                    [2 * i..2 * i + 2],
                16,
            )
            .unwrap()
        })
        .collect();
    PolicyPublicKey::new(
        SignaturePolicy::Ed25519,
        vec![PublicKey::from_raw(AlgorithmId::Ed25519, bytes).unwrap()],
    )
    .unwrap()
}

#[test]
fn genesis_is_deterministic_and_commits_to_its_configuration() {
    let (a, b) = (
        User::new(SignaturePolicy::Ed25519),
        User::new(SignaturePolicy::MlDsa65),
    );
    let c1 = Chain::new(PARAMS, &[(&a, 100), (&b, 50)]);
    let c2 = Chain::new(PARAMS, &[(&b, 50), (&a, 100)]);
    // account order in the configuration changes the configuration hash (parent) but not the
    // state; identical configurations give identical blocks
    assert_eq!(c1.head.state_root, c2.head.state_root);
    assert_ne!(c1.head.parent, c2.head.parent);
    assert_eq!(
        Chain::new(PARAMS, &[(&a, 100), (&b, 50)])
            .head
            .id()
            .unwrap(),
        c1.head.id().unwrap()
    );
    assert_ne!(
        Chain::new(PARAMS, &[(&a, 101), (&b, 50)])
            .head
            .id()
            .unwrap(),
        c1.head.id().unwrap()
    );
    let other_params = ChainParams {
        max_block_bytes: 1 << 19,
        ..PARAMS
    };
    assert_ne!(
        Chain::new(other_params, &[(&a, 100), (&b, 50)])
            .head
            .id()
            .unwrap(),
        c1.head.id().unwrap()
    );
    assert_eq!(c1.state.total_balance(), Some(Amount(150)));
    assert_eq!(c1.head.height, Height(0));
    // configuration encoding round trip
    let g = Genesis {
        params: PARAMS,
        accounts: vec![GenesisAccount {
            key: a.pk().clone(),
            balance: Amount(1),
        }],
    };
    assert_eq!(
        decode_exact::<Genesis>(&encode_to_vec(&g).unwrap()).unwrap(),
        g
    );
}

#[test]
fn invalid_genesis_configurations_are_rejected() {
    let a = User::new(SignaturePolicy::Ed25519);
    let acct = |key: &PolicyPublicKey, b: u128| GenesisAccount {
        key: key.clone(),
        balance: Amount(b),
    };
    let g = |params: ChainParams, accounts: Vec<GenesisAccount>| {
        genesis(&P, &Genesis { params, accounts })
    };
    assert_eq!(
        g(PARAMS, vec![acct(a.pk(), 1), acct(a.pk(), 2)]).unwrap_err(),
        RuntimeError::Genesis("duplicate account")
    );
    let b = User::new(SignaturePolicy::Ed25519);
    assert_eq!(
        g(PARAMS, vec![acct(a.pk(), u128::MAX), acct(b.pk(), 1)]).unwrap_err(),
        RuntimeError::Genesis("total supply overflows")
    );
    assert!(matches!(
        g(PARAMS, vec![acct(&small_order_ed25519_key(), 1)]).unwrap_err(),
        RuntimeError::GenesisKey {
            index: 0,
            error: CryptoError::InvalidKey
        }
    ));
    let h = User::new(SignaturePolicy::HybridEd25519MlDsa65);
    let strict = ChainParams {
        allow_experimental: false,
        ..PARAMS
    };
    assert_eq!(
        g(strict, vec![acct(h.pk(), 1)]).unwrap_err(),
        RuntimeError::Genesis("experimental policy not allowed")
    );
    for max in [0, 10, qorion_runtime::MAX_BLOCK_BYTES_LIMIT + 1] {
        let p = ChainParams {
            max_block_bytes: max,
            ..PARAMS
        };
        assert_eq!(
            g(p, vec![]).unwrap_err(),
            RuntimeError::Genesis("max_block_bytes out of range")
        );
    }
}

#[test]
fn create_account_and_transfers() {
    let alice = User::new(SignaturePolicy::Ed25519);
    let bob = User::new(SignaturePolicy::MlDsa65);
    let mut c = Chain::new(PARAMS, &[(&alice, 1000)]);
    c.commit(vec![alice.create(0, bob.pk()), alice.pay(1, &bob, 300)]);
    assert_eq!((c.balance(&alice), c.balance(&bob)), (700, 300));
    assert_eq!((c.nonce(&alice), c.nonce(&bob)), (2, 0));
    c.commit(vec![bob.pay(0, &alice, 100), alice.pay(2, &bob, 1)]);
    assert_eq!((c.balance(&alice), c.balance(&bob)), (799, 201));
    assert_eq!(c.state.total_balance(), Some(Amount(1000)));
    assert_eq!(c.head.height, Height(2));
    // the chain replays from genesis to the same state (blocks round-trip through bytes)
    let mut replay = Chain::new(PARAMS, &[(&alice, 1000)]);
    for b in &c.blocks[1..] {
        let b = Block::from_bytes(&b.to_bytes().unwrap()).unwrap();
        replay.apply(&b).unwrap();
    }
    assert_eq!(replay.state, c.state);
    assert_eq!(replay.head, c.head);
}

#[test]
fn execution_rules() {
    let alice = User::new(SignaturePolicy::Ed25519);
    let bob = User::new(SignaturePolicy::Ed25519);
    let stranger = User::new(SignaturePolicy::Ed25519);
    let c = Chain::new(PARAMS, &[(&alice, 10), (&bob, u128::MAX - 10)]);
    let reject = |tx: SignedTransaction| {
        build_block(&P, &c.params, &c.state, &c.head, [tx])
            .unwrap()
            .rejected[0]
            .rejection
            .clone()
            .unwrap()
    };
    assert_eq!(
        reject(stranger.pay(0, &alice, 1)),
        TxRejection::UnknownSender
    );
    assert_eq!(
        reject(alice.pay(0, &stranger, 1)),
        TxRejection::UnknownRecipient
    );
    assert_eq!(
        reject(alice.pay(0, &bob, 11)),
        TxRejection::InsufficientBalance
    );
    assert_eq!(
        reject(alice.create(0, bob.pk())),
        TxRejection::AccountExists
    );
    assert_eq!(
        reject(alice.create(0, &small_order_ed25519_key())),
        TxRejection::InvalidKey(CryptoError::InvalidKey)
    );
    assert!(matches!(
        reject(alice.pay(1, &bob, 1)),
        TxRejection::Tx(TxError::NonceMismatch { .. })
    ));
    // bob's balance + 10 is at the supply limit; the transfer itself is fine
    assert!(
        build_block(&P, &c.params, &c.state, &c.head, [alice.pay(0, &bob, 10)])
            .unwrap()
            .rejected
            .is_empty()
    );
    // expiry: valid_until below the next height
    let mut body = alice.pay(0, &bob, 1).body;
    body.valid_until = Height(0);
    let expired = body.sign(&alice.signer).unwrap();
    assert!(matches!(
        reject(expired),
        TxRejection::Tx(TxError::Expired { .. })
    ));
    // wrong chain
    let mut body = alice.pay(0, &bob, 1).body;
    body.chain_id = ChainId(10);
    assert_eq!(
        reject(body.sign(&alice.signer).unwrap()),
        TxRejection::Tx(TxError::WrongChain)
    );
}

#[test]
fn an_invalid_block_changes_nothing() {
    let alice = User::new(SignaturePolicy::Ed25519);
    let bob = User::new(SignaturePolicy::Ed25519);
    let mut c = Chain::new(PARAMS, &[(&alice, 100), (&bob, 0)]);
    let before = (c.state.clone(), c.head);
    // first transaction valid, second replays its nonce
    let blk = c.forge(
        vec![alice.pay(0, &bob, 1), alice.pay(0, &bob, 2)],
        Hash32([0; 32]),
    );
    assert!(matches!(
        c.apply(&blk),
        Err(RuntimeError::Tx {
            index: 1,
            rejection: TxRejection::Tx(TxError::NonceMismatch { .. })
        })
    ));
    assert_eq!((c.state.clone(), c.head), before);
}

#[test]
fn header_fields_are_checked() {
    let alice = User::new(SignaturePolicy::Ed25519);
    let bob = User::new(SignaturePolicy::Ed25519);
    let c = Chain::new(PARAMS, &[(&alice, 100), (&bob, 0)]);
    let good = build_block(
        &P,
        &c.params,
        &c.state,
        &c.head,
        [alice.pay(0, &bob, 5), alice.pay(1, &bob, 6)],
    )
    .unwrap()
    .block;
    let check = |b: &Block| execute_block(&P, &c.params, &c.state, &c.head, b);
    assert!(check(&good).is_ok());
    let tamper = |f: &dyn Fn(&mut Block)| {
        let mut b = good.clone();
        f(&mut b);
        check(&b).unwrap_err()
    };
    assert_eq!(
        tamper(&|b| b.header.chain_id = ChainId(1)),
        RuntimeError::WrongChain
    );
    assert!(matches!(
        tamper(&|b| b.header.height = Height(2)),
        RuntimeError::WrongHeight { .. }
    ));
    assert_eq!(
        tamper(&|b| b.header.parent = Hash32([1; 32])),
        RuntimeError::WrongParent
    );
    assert_eq!(
        tamper(&|b| b.header.tx_count = 1),
        RuntimeError::TxCountMismatch
    );
    assert_eq!(
        tamper(&|b| b.header.tx_root = Hash32([1; 32])),
        RuntimeError::TxRootMismatch
    );
    assert_eq!(
        tamper(&|b| b.header.state_root = Hash32([1; 32])),
        RuntimeError::StateRootMismatch
    );
    assert_eq!(tamper(&|b| b.txs.swap(0, 1)), RuntimeError::TxRootMismatch);
    assert_eq!(
        tamper(&|b| {
            b.txs.pop();
        }),
        RuntimeError::TxCountMismatch
    );
    // size limit: the same block on a chain whose limit is one byte smaller
    let size = good.to_bytes().unwrap().len();
    let tight = ChainParams {
        max_block_bytes: (size - 1) as u32,
        ..PARAMS
    };
    assert_eq!(
        execute_block(&P, &tight, &c.state, &c.head, &good).unwrap_err(),
        RuntimeError::TooLarge {
            max: (size - 1) as u32,
            found: size
        }
    );
}

#[test]
fn replay_across_blocks_is_rejected() {
    let alice = User::new(SignaturePolicy::MlDsa65);
    let bob = User::new(SignaturePolicy::Ed25519);
    let mut c = Chain::new(PARAMS, &[(&alice, 100), (&bob, 0)]);
    let tx = alice.pay(0, &bob, 10);
    c.commit(vec![tx.clone()]);
    let root = c.state.root().unwrap();
    let again = c.forge(vec![tx], root);
    assert!(matches!(
        c.apply(&again),
        Err(RuntimeError::Tx {
            index: 0,
            rejection: TxRejection::Tx(TxError::NonceMismatch { .. })
        })
    ));
    assert_eq!(c.balance(&bob), 10);
}

#[test]
fn key_rotation_ed25519_to_ml_dsa_keeps_the_account() {
    let mut alice = User::new(SignaturePolicy::Ed25519);
    let bob = User::new(SignaturePolicy::Ed25519);
    let mut c = Chain::new(PARAMS, &[(&alice, 100), (&bob, 0)]);
    let id = alice.id;
    // a transfer pre-signed with the old key for the nonce after the rotation
    let presigned = alice.pay(1, &bob, 5);
    let new = signer(SignaturePolicy::MlDsa65);
    c.commit(vec![alice.tx(
        0,
        Payload::RotateKey {
            new_key: new.public_key().clone(),
        },
    )]);
    let acct = c.state.get(&id).unwrap();
    assert_eq!(&acct.key, new.public_key());
    assert_eq!((acct.nonce, acct.balance), (Nonce(1), Amount(100)));
    assert_ne!(AccountId::of(new.public_key()), id);
    // the old key no longer controls the account
    let root = c.state.root().unwrap();
    assert!(matches!(
        c.apply(&c.forge(vec![presigned], root)),
        Err(RuntimeError::Tx {
            rejection: TxRejection::Tx(TxError::PolicyMismatch),
            ..
        })
    ));
    // a body with the new policy signed by some other ML-DSA key: the signature fails
    let old_policy_body = TransactionBody {
        policy: SignaturePolicy::MlDsa65,
        ..alice.pay(1, &bob, 5).body
    };
    let other = signer(SignaturePolicy::MlDsa65);
    let wrong_key = old_policy_body.clone().sign(&other).unwrap();
    assert!(matches!(
        c.apply(&c.forge(vec![wrong_key], root)),
        Err(RuntimeError::Tx {
            rejection: TxRejection::Tx(TxError::Crypto(_)),
            ..
        })
    ));
    // the new key does
    alice.signer = new;
    c.commit(vec![alice.pay(1, &bob, 5)]);
    assert_eq!((c.balance(&alice), c.balance(&bob)), (95, 5));
    // rotation to an invalid key is rejected
    let bad = alice.tx(
        2,
        Payload::RotateKey {
            new_key: small_order_ed25519_key(),
        },
    );
    assert_eq!(
        build_block(&P, &c.params, &c.state, &c.head, [bad])
            .unwrap()
            .rejected[0]
            .rejection,
        Some(TxRejection::InvalidKey(CryptoError::InvalidKey))
    );
}

#[test]
fn the_original_key_cannot_recreate_a_rotated_account() {
    let mut alice = User::new(SignaturePolicy::Ed25519);
    let bob = User::new(SignaturePolicy::Ed25519);
    let original = alice.pk().clone();
    let mut c = Chain::new(PARAMS, &[(&alice, 1), (&bob, 1)]);
    let new = signer(SignaturePolicy::MlDsa65);
    c.commit(vec![alice.tx(
        0,
        Payload::RotateKey {
            new_key: new.public_key().clone(),
        },
    )]);
    alice.signer = new;
    let reject = build_block(&P, &c.params, &c.state, &c.head, [bob.create(0, &original)])
        .unwrap()
        .rejected;
    assert_eq!(reject[0].rejection, Some(TxRejection::AccountExists));
}

#[test]
fn build_block_skips_invalid_and_oversized_candidates() {
    let alice = User::new(SignaturePolicy::Ed25519);
    let bob = User::new(SignaturePolicy::SlhDsaSha2_192s);
    let c = Chain::new(
        ChainParams {
            max_block_bytes: 20_000,
            ..PARAMS
        },
        &[(&alice, 100), (&bob, 100)],
    );
    let big = bob.pay(0, &alice, 1); // 16 351 bytes
    let built = build_block(
        &P,
        &c.params,
        &c.state,
        &c.head,
        [
            alice.pay(0, &bob, 1),
            alice.pay(0, &bob, 2), // nonce reuse
            big.clone(),
            alice.pay(1, &bob, 3),
            bob.pay(0, &alice, 1), // fits no more after `big`
        ],
    )
    .unwrap();
    assert_eq!(built.block.txs.len(), 3);
    assert_eq!(built.rejected.len(), 2);
    assert!(matches!(
        built.rejected[0].rejection,
        Some(TxRejection::Tx(TxError::NonceMismatch { .. }))
    ));
    assert_eq!(built.rejected[1].rejection, None);
    assert!(built.block.to_bytes().unwrap().len() <= 20_000);
    assert_eq!(
        execute_block(&P, &c.params, &c.state, &c.head, &built.block).unwrap(),
        built.changes
    );
}

#[test]
fn both_providers_compute_the_same_transition() {
    // Blocks built with RustCrypto are validated with AWS-LC (Ed25519, ML-DSA-65 and the
    // hybrid; AWS-LC has no SLH-DSA).
    let users: Vec<User> = [
        SignaturePolicy::Ed25519,
        SignaturePolicy::MlDsa65,
        SignaturePolicy::HybridEd25519MlDsa65,
    ]
    .into_iter()
    .map(User::new)
    .collect();
    let newcomer = User::new(SignaturePolicy::MlDsa65);
    let mut c = Chain::new(PARAMS, &[(&users[0], 50), (&users[1], 50), (&users[2], 50)]);
    let rotated = signer(SignaturePolicy::HybridEd25519MlDsa65);
    let blocks = vec![
        vec![
            users[0].pay(0, &users[1], 7),
            users[1].pay(0, &users[2], 9),
            users[2].create(0, newcomer.pk()),
        ],
        vec![
            users[2].pay(1, &newcomer, 4),
            users[0].tx(
                1,
                Payload::RotateKey {
                    new_key: rotated.public_key().clone(),
                },
            ),
        ],
    ];
    let mut aws_state = c.state.clone();
    let mut aws_head = c.head;
    for txs in blocks {
        let blk = c.commit(txs);
        apply_block(&AwsLcProvider, &PARAMS, &mut aws_state, &aws_head, &blk).unwrap();
        aws_head = blk.header;
    }
    assert_eq!(aws_state, c.state);
    assert_eq!(aws_state.root().unwrap(), c.head.state_root);
}

#[test]
fn randomized_blocks_preserve_invariants_and_replay_identically() {
    // Random transfers, account creations and rotations among Ed25519 users over 20 blocks.
    // Invariants: total supply constant; each account's nonce equals the number of its
    // included transactions; a fresh node replaying the blocks reaches the same state.
    let mut rng = Rng::new(0x5eed);
    let mut users: Vec<User> = (0..6)
        .map(|_| User::new(SignaturePolicy::Ed25519))
        .collect();
    let genesis_accounts: Vec<(&User, u128)> = users.iter().map(|u| (u, 1000)).collect();
    let mut c = Chain::new(PARAMS, &genesis_accounts);
    let mut replay = Chain::new(PARAMS, &genesis_accounts);
    drop(genesis_accounts);
    let mut live = users.len(); // users[..live] have accounts
    let mut sent = [0u64; 16];
    for _ in 0..20 {
        let mut txs = Vec::new();
        let mut next_nonce: Vec<u64> = (0..users.len())
            .map(|i| if i < live { c.nonce(&users[i]) } else { 0 })
            .collect();
        let mut balances: Vec<u128> = (0..users.len())
            .map(|i| if i < live { c.balance(&users[i]) } else { 0 })
            .collect();
        let mut pending_rotations = Vec::new();
        for _ in 0..(rng.below(6) + 1) {
            let s = rng.below(live);
            if pending_rotations.contains(&s) {
                continue;
            }
            match rng.below(10) {
                0 if users.len() < 16 => {
                    let n = User::new(SignaturePolicy::Ed25519);
                    txs.push(users[s].create(next_nonce[s], n.pk()));
                    users.push(n);
                    next_nonce.push(0);
                    balances.push(0);
                }
                1 => {
                    let new = signer(SignaturePolicy::Ed25519);
                    txs.push(users[s].tx(
                        next_nonce[s],
                        Payload::RotateKey {
                            new_key: new.public_key().clone(),
                        },
                    ));
                    pending_rotations.push(s);
                    // the new key signs from the next block on
                    users[s].signer = new;
                }
                _ => {
                    let r = rng.below(live);
                    if r == s || balances[s] == 0 {
                        continue;
                    }
                    let amount = rng.below(balances[s].min(500) as usize) as u128 + 1;
                    let amount = amount.min(balances[s]);
                    txs.push(users[s].pay(next_nonce[s], &users[r], amount));
                    balances[s] -= amount;
                    balances[r] += amount;
                }
            }
            next_nonce[s] += 1;
            sent[s] += 1;
        }
        if txs.is_empty() {
            continue;
        }
        let blk = c.commit(txs);
        live = users.len();
        replay.apply(&blk).unwrap();
    }
    assert_eq!(c.state.total_balance(), Some(Amount(6000)));
    for (i, u) in users.iter().enumerate() {
        assert_eq!(c.nonce(u), sent[i], "user {i}");
    }
    assert_eq!(replay.state, c.state);
    assert!(c.head.height.0 >= 15);
}
