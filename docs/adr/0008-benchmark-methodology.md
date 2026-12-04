# ADR-0008: Custom process-isolated benchmark harness with raw samples

Status: Accepted (M0, 2026-12-04)

## Context
EXP-001 needs median, p95 and p99, every raw sample stored, peak memory per scheme, CPU time,
multi-threaded throughput and an environment record. Criterion reports bootstrapped estimates
and does not keep per-iteration samples in a stable export, nor isolate memory per scheme.

## Decision
* `experiments/EXP-001-signature-benchmark` is a small binary: one worker **process** per
  (provider, scheme) for isolated peak RSS; per-iteration `Instant` timing; warm-up; iteration
  count bounded by a target, a minimum and a time budget; nearest-rank percentiles (p95 only for
  n ≥ 20, p99 only for n ≥ 100); raw samples as CSV, summaries as JSON.
* Release profile with `codegen-units = 1`, thin LTO, debug symbols; the harness refuses debug
  builds.
* Criterion may be added later for regression benchmarks in CI; it is not used for EXP-001.

## Consequences
* Fewer dependencies; full control over what is recorded.
* The harness itself must be tested (statistics unit tests, smoke run in the test suite).
