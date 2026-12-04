//! Merkle inclusion verification never panics on arbitrary input, and never accepts a proof
//! for a leaf that is not in the tree it was built from.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qorion_hashing::Hash32;

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    // tree of n leaves derived from the input; claimed index, leaf and path from the rest
    let n = usize::from(data[0]) + 1;
    let index = u64::from(data[1]);
    let leaves: Vec<Hash32> = (0..n)
        .map(|i| qorion_merkle::leaf_hash(&[data[2], i as u8]))
        .collect();
    let root = qorion_merkle::root(&leaves);
    let path: Vec<Hash32> = data[3..]
        .chunks_exact(32)
        .map(|c| Hash32(c.try_into().expect("32 bytes")))
        .collect();
    let leaf = qorion_merkle::leaf_hash(&[data[2].wrapping_add(1), 0xff]); // never one of the leaves
    assert!(!qorion_merkle::verify_inclusion(
        index, n as u64, &leaf, &path, &root
    ));
    // the genuine proof for a valid index always verifies
    let i = (index as usize) % n;
    let proof = qorion_merkle::inclusion_proof(&leaves, i).expect("in range");
    assert!(qorion_merkle::verify_inclusion(
        i as u64, n as u64, &leaves[i], &proof, &root
    ));
});
