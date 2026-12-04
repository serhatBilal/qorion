# EXP-001 harness (`exp001`)

Methodology: `docs/experiments/EXP-001.md`. Design decision: ADR-0008.

```sh
# full measurement (takes tens of minutes; results are never overwritten)
cargo run --release -p qorion-exp001 -- run --profile full --out results/EXP-001/<date>
# quicker check
cargo run --release -p qorion-exp001 -- run --profile quick --out /tmp/exp001-quick
# pipeline check only (numbers not meaningful)
cargo run --release -p qorion-exp001 -- run --profile smoke --out /tmp/exp001-smoke
# regenerate the report from an existing run
cargo run --release -p qorion-exp001 -- report --in results/EXP-001/<date>
```

Output of a run:

| path | content |
|---|---|
| `environment.json` | CPU, RAM, OS, kernel, governor, rustc, build profile, git commit, provider and dependency versions |
| `summary/<provider>__<scheme>.json` | statistics per series, sizes, modelled overhead, parallel throughput, peak RSS |
| `summary/baseline.json` | peak RSS of a worker that does no cryptography |
| `raw/<provider>__<scheme>.samples.csv` | every timed iteration (ns) |
| `raw/<provider>__<scheme>.series.csv` | one row of statistics per series |
| `report.md` | tables generated from the JSON files |

The harness refuses debug builds and non-empty output directories.
