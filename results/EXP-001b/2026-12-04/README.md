# EXP-001b 2026-12-04: repeatability at a fixed CPU frequency

Analysis: `docs/experiments/EXP-001.md`, section *EXP-001b*.

Setup: `infrastructure/scripts/cpufreq-pin.sh pin 2600000` (turbo off, performance governor,
2.6 GHz on all CPUs), AC power.

| path | content |
|---|---|
| `run-{1,2,3}/` | three `exp001 run --profile full --require-fixed-frequency` runs at commit `44be0e4` (layout as in `results/EXP-001/2026-12-04/README.md`) |
| `run-N/raw/cpufreq.csv.xz` | frequency and package temperature, 100 ms samples (xz-compressed after the run) |
| `run-N/summary/cpufreq.json` | per-worker frequency and thermal-throttle summary |
| `compare/` | `exp001 compare` over the three runs: run medians, CV, relative range |
| `sigvar/` | `exp001 sigvar`: verification time over many distinct signatures (per-signature CSV + summary) |
| `layout/` | RustCrypto/AWS-LC Ed25519 verification per process with ASLR on and off (`setarch -R`); each row is one key's median over 10 signatures × 51 repetitions |

`layout/` was produced with:

```sh
for i in $(seq 1 20); do [setarch -R] exp001 sigvar --provider rustcrypto --algorithm Ed25519 \
  --keys 5 --sigs 10 --reps 51 --out <tmp>; done   # per_key_p50 of each process -> CSV
```

Verify sample checksums: in `run-N/raw`, as in the EXP-001 results README.
