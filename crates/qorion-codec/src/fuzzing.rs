//! Canonicality checks over random and mutated inputs (feature `fuzzing`).
//!
//! The property checked for a type `T` is the definition of a canonical encoding:
//!
//! > for every byte string `b`: decoding `b` never panics, and if `decode_exact::<T>(b)`
//! > succeeds with `v`, then `encode(v) == b`.
//!
//! So no value has two accepted encodings. Inputs are random strings and single/multi-byte
//! mutations (flips, insertions, deletions, truncations, length-field edits) of valid
//! encodings. The generator is a fixed-seed SplitMix64, so failures reproduce exactly. This is
//! not coverage-guided fuzzing.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::panic,
    missing_docs
)]

use crate::{Decode, Encode, decode_exact, encode_to_vec};

/// SplitMix64 (Steele, Lea, Flood 2014): a small deterministic generator for test inputs.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish in `0..n` (`n > 0`; modulo bias is irrelevant here).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
}

/// One random mutation of `b`.
pub fn mutate(rng: &mut Rng, b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    match rng.below(7) {
        0 if !v.is_empty() => {
            let i = rng.below(v.len());
            v[i] ^= 1 << rng.below(8);
        }
        1 if !v.is_empty() => {
            let i = rng.below(v.len());
            v[i] = rng.next_u64() as u8;
        }
        2 => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.next_u64() as u8);
        }
        3 if !v.is_empty() => {
            let i = rng.below(v.len());
            v.remove(i);
        }
        4 => v.truncate(rng.below(v.len() + 1)),
        5 => {
            let n = 1 + rng.below(4);
            v.extend(rng.bytes(n));
        }
        // overwrite 4 bytes with a small or huge big-endian number: hits length fields
        _ if v.len() >= 4 => {
            let i = rng.below(v.len() - 3);
            let n: u32 = if rng.below(2) == 0 {
                rng.below(64) as u32
            } else {
                rng.next_u64() as u32
            };
            v[i..i + 4].copy_from_slice(&n.to_be_bytes());
        }
        _ => v.push(0),
    }
    v
}

/// Check the canonicality property on `b`. Returns whether `b` decoded.
///
/// # Panics
/// If `b` decodes to a value whose encoding differs from `b` (test failure).
pub fn check_bytes<T: Decode + Encode>(b: &[u8]) -> bool {
    match decode_exact::<T>(b) {
        Err(_) => false,
        Ok(v) => {
            let again =
                encode_to_vec(&v).unwrap_or_else(|e| panic!("decoded value fails to encode: {e}"));
            assert_eq!(again, b, "accepted a non-canonical encoding");
            true
        }
    }
}

/// Run `random` purely random inputs (length 0..max_len) and `mutations` mutations
/// (1–3 stacked) of each seed encoding. Returns the number of accepted mutated inputs.
pub fn run<T: Decode + Encode>(
    seed: u64,
    seeds: &[Vec<u8>],
    random: usize,
    max_len: usize,
    mutations: usize,
) -> usize {
    let mut rng = Rng::new(seed);
    for s in seeds {
        assert!(check_bytes::<T>(s), "seed encoding does not decode");
    }
    for _ in 0..random {
        let n = rng.below(max_len + 1);
        let b = rng.bytes(n);
        check_bytes::<T>(&b);
    }
    let mut accepted = 0;
    for s in seeds {
        for _ in 0..mutations {
            let mut b = s.clone();
            for _ in 0..=rng.below(3) {
                b = mutate(&mut rng, &b);
            }
            accepted += usize::from(check_bytes::<T>(&b));
        }
    }
    accepted
}
