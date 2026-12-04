//! Verification cost across distinct signatures (EXP-001b).
//!
//! The main harness times verification of one fixed signature per series. If the verification
//! cost depends on the signature (variable-time scalar multiplication in Ed25519, digest-
//! dependent WOTS+ chain lengths in SLH-DSA), a series median describes that one signature,
//! and a new run, with a new hedged signature, lands elsewhere. Here one key signs one
//! 1 KiB message `sigs` times (hedged signing gives distinct signatures); each signature is
//! verified `reps` times and its median kept. The spread of those medians across signatures,
//! against the within-signature spread, separates the two sources of variation. With
//! `keys > 1` the procedure is repeated for further keys in the same process, which separates
//! key-dependent from process-dependent (memory layout) effects.

use std::fmt::Write as _;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use qorion_crypto::{AlgorithmId, CryptoError, SignatureProvider};
use serde::Serialize;

use crate::bench::payload;

#[derive(Debug, Serialize)]
pub struct SigVar {
    pub provider: String,
    pub algorithm: String,
    pub keys: usize,
    /// Signatures per key.
    pub signatures: usize,
    pub reps: usize,
    /// Distribution of per-signature medians (ns).
    pub sig_median_min: u64,
    pub sig_median_p50: u64,
    pub sig_median_max: u64,
    /// (max − min) / median of the per-signature medians.
    pub across_signatures_rel_range: f64,
    /// Median of the per-signature medians, for each key (ns).
    pub per_key_p50: Vec<u64>,
    /// Median over signatures of (p75 − p25) / median within a signature.
    pub within_signature_rel_iqr: f64,
}

fn q(sorted: &[u64], p: f64) -> u64 {
    let rank = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// # Errors
/// Any cryptographic failure (a signature that does not verify aborts the measurement).
pub fn run(
    provider: &dyn SignatureProvider,
    alg: AlgorithmId,
    keys: usize,
    sigs: usize,
    reps: usize,
    csv: &Path,
) -> Result<SigVar, CryptoError> {
    let msg = payload(1024);
    let mut medians = Vec::with_capacity(sigs * keys);
    let mut iqrs = Vec::with_capacity(sigs * keys);
    let mut per_key_p50 = Vec::with_capacity(keys);
    let mut out = String::from("key,signature,median_ns,p25_ns,p75_ns\n");
    for k in 0..keys {
        let (sk, pk) = provider.generate_signing_key(alg)?;
        let signer = provider.signer(&sk)?;
        let mut key_medians = Vec::with_capacity(sigs);
        for i in 0..sigs {
            let sig = signer.sign(&msg)?;
            for _ in 0..3 {
                provider.verify_raw(&pk, &msg, &sig)?; // warm-up
            }
            let mut t = Vec::with_capacity(reps);
            for _ in 0..reps {
                let t0 = Instant::now();
                provider.verify_raw(&pk, black_box(&msg), black_box(&sig))?;
                t.push(t0.elapsed().as_nanos() as u64);
            }
            t.sort_unstable();
            let (m, a, b) = (q(&t, 0.5), q(&t, 0.25), q(&t, 0.75));
            let _ = writeln!(out, "{k},{i},{m},{a},{b}");
            medians.push(m);
            key_medians.push(m);
            iqrs.push((b - a) as f64 / m as f64);
        }
        key_medians.sort_unstable();
        per_key_p50.push(q(&key_medians, 0.5));
    }
    std::fs::write(csv, out).map_err(|_| CryptoError::Provider("write failed"))?;
    medians.sort_unstable();
    iqrs.sort_by(f64::total_cmp);
    let p50 = q(&medians, 0.5);
    Ok(SigVar {
        provider: provider.name().to_string(),
        algorithm: alg.name().to_string(),
        keys,
        signatures: sigs,
        reps,
        sig_median_min: medians[0],
        sig_median_p50: p50,
        sig_median_max: medians[medians.len() - 1],
        across_signatures_rel_range: (medians[medians.len() - 1] - medians[0]) as f64 / p50 as f64,
        per_key_p50,
        within_signature_rel_iqr: iqrs[iqrs.len() / 2],
    })
}
