# EXP-005 run of 2026-12-05 (full profile)

* Harness commit `8e164d8` (clean tree), release build; `exp005 run --profile full`.
* Hypotheses registered in `25c5884`, before this run (`docs/experiments/EXP-005.md`).
* Intel i7-9750H, frequency **not fixed** (powersave governor, turbo on): busiest-CPU median
  4.4–4.5 GHz in every job. The larger jobs reached 94–96 °C and recorded thermal throttle
  events (up to 2 520 core events in ML-DSA-65 / 100k), yet the state-root CV stayed at
  0.1–0.5 % for n ≥ 100k (9.3 % for the shortest series, Ed25519 / 1k).
* `report.md` holds the tables; `summary/*.json` the per-job statistics (medians, SD, min,
  max); `raw/cpufreq.csv` the 100 ms frequency and temperature samples.
