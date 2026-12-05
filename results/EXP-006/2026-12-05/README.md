# EXP-006 run of 2026-12-05 (full profile)

* Harness commit `46ed4ab` (clean tree), release build; `exp006 run --profile full`.
* Hypotheses registered in `8d7116f`, before the implementation and this run.
* **Known bias:** this harness version took the block's recipients as the lowest account ids,
  which lie next to each other in the tree and share paths. `overlay_root`, `execute_block`
  and `apply` are therefore optimistic here; `insert_root` (random ids) is not affected. See
  `../2026-12-05-followup/`, which corrects it.
* Intel i7-9750H, frequency not fixed (turbo): busiest-CPU median 4.40–4.49 GHz; up to 96 °C
  with thermal throttle events in all but the first job.
