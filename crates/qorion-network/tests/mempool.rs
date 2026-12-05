//! Mempool admission (RFC-0005 §6).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Net, P};
use qorion_network::mempool::{Mempool, NotAdmitted};
use qorion_primitives::Height;

#[test]
fn one_transaction_per_sender_and_nonce_first_seen_wins() {
    let net = Net::new("mempool-nonce", 1);
    let (_, state) = qorion_runtime::genesis(&P, &net.genesis).unwrap();
    let params = net.genesis.params;
    let mut m = Mempool::default();
    let first = net.transfer(0, 0, 1);
    let id = m
        .admit(&P, &params, &state, Height(1), first.clone())
        .unwrap();
    // the same transaction again, then a variant of the same nonce
    assert_eq!(
        m.admit(&P, &params, &state, Height(1), first),
        Err(NotAdmitted::Duplicate)
    );
    assert_eq!(
        m.admit(&P, &params, &state, Height(1), net.transfer(0, 0, 2)),
        Err(NotAdmitted::NonceTaken)
    );
    // other nonces of the same sender, and the other sender's nonce 0, are unaffected
    m.admit(&P, &params, &state, Height(1), net.transfer(0, 1, 2))
        .unwrap();
    m.admit(&P, &params, &state, Height(1), net.transfer(1, 0, 2))
        .unwrap();
    assert_eq!(m.len(), 3);
    // removing the first frees its slot for another transaction
    m.remove(&id);
    m.admit(&P, &params, &state, Height(1), net.transfer(0, 0, 3))
        .unwrap();
    assert_eq!(m.len(), 3);
    net.cleanup();
}

#[test]
fn pruning_frees_the_slots_of_dropped_transactions() {
    let net = Net::new("mempool-prune", 1);
    let (_, state) = qorion_runtime::genesis(&P, &net.genesis).unwrap();
    let params = net.genesis.params;
    let mut m = Mempool::default();
    let mut short = net.transfer(0, 0, 1).body;
    short.valid_until = Height(1);
    let short = short.sign(&net.users[0]).unwrap();
    m.admit(&P, &params, &state, Height(1), short).unwrap();
    assert_eq!(
        m.admit(&P, &params, &state, Height(1), net.transfer(0, 0, 9)),
        Err(NotAdmitted::NonceTaken)
    );
    // at height 2 it has expired: pruning drops it and frees its slot
    m.prune(&state, Height(2));
    assert!(m.is_empty());
    m.admit(&P, &params, &state, Height(2), net.transfer(0, 0, 9))
        .unwrap();
    net.cleanup();
}
