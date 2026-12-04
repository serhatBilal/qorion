//! Measurement support shared by the QORION experiments (EXP-001, EXP-003): latency
//! statistics, the test-environment record, CPU frequency / thermal monitoring and SVG dot
//! plots. Methodology: ADR-0008.

// Measurement code, not protocol code: float statistics and casts are intended here.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    missing_docs
)]

pub mod charts;
pub mod cpufreq;
pub mod env;
pub mod stats;
