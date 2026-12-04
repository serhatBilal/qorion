//! Summary statistics of latency samples.
//!
//! Percentiles use the nearest-rank method on the sorted samples: `p_q = x[ceil(q * n) - 1]`.
//! A percentile is reported only when the sample is large enough for it to be distinct from the
//! maximum: p95 needs n >= 20, p99 needs n >= 100 (otherwise `null`).

use serde::Serialize;

/// Summary of one measurement series, in nanoseconds.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct Summary {
    pub n: usize,
    pub mean_ns: f64,
    pub sd_ns: f64,
    pub min_ns: u64,
    pub median_ns: f64,
    pub p95_ns: Option<u64>,
    pub p99_ns: Option<u64>,
    pub max_ns: u64,
    /// Single-thread operations per second, `1e9 / mean`.
    pub ops_per_sec: f64,
}

fn nearest_rank(sorted: &[u64], q: f64) -> Option<u64> {
    let n = sorted.len();
    let rank = (q * n as f64).ceil() as usize;
    sorted.get(rank.max(1) - 1).copied()
}

/// Summarise samples; `None` for an empty input.
#[must_use]
pub fn summarize(samples: &[u64]) -> Option<Summary> {
    if samples.is_empty() {
        return None;
    }
    let mut s = samples.to_vec();
    s.sort_unstable();
    let n = s.len();
    let mean = s.iter().map(|&x| x as f64).sum::<f64>() / n as f64;
    let var = if n > 1 {
        s.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / (n - 1) as f64
    } else {
        0.0
    };
    let median = if n % 2 == 1 {
        s[n / 2] as f64
    } else {
        (s[n / 2 - 1] as f64 + s[n / 2] as f64) / 2.0
    };
    Some(Summary {
        n,
        mean_ns: mean,
        sd_ns: var.sqrt(),
        min_ns: s[0],
        median_ns: median,
        p95_ns: if n >= 20 {
            nearest_rank(&s, 0.95)
        } else {
            None
        },
        p99_ns: if n >= 100 {
            nearest_rank(&s, 0.99)
        } else {
            None
        },
        max_ns: s[n - 1],
        ops_per_sec: if mean > 0.0 {
            1e9 / mean
        } else {
            f64::INFINITY
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        let v: Vec<u64> = (1..=100).collect();
        let s = summarize(&v).unwrap();
        assert_eq!(s.n, 100);
        assert_eq!(s.min_ns, 1);
        assert_eq!(s.max_ns, 100);
        assert!((s.mean_ns - 50.5).abs() < 1e-9);
        assert!((s.median_ns - 50.5).abs() < 1e-9);
        assert_eq!(s.p95_ns, Some(95));
        assert_eq!(s.p99_ns, Some(99));
        assert!((s.sd_ns - 29.011_491_975_882_016).abs() < 1e-9);
    }

    #[test]
    fn small_samples_omit_tail_percentiles() {
        let s = summarize(&[5, 1, 3]).unwrap();
        assert_eq!(s.median_ns, 3.0);
        assert_eq!(s.p95_ns, None);
        assert_eq!(s.p99_ns, None);
        assert!(summarize(&[]).is_none());
        let s = summarize(&(1..=20).collect::<Vec<u64>>()).unwrap();
        assert_eq!(s.p95_ns, Some(19));
        assert_eq!(s.p99_ns, None);
    }
}
