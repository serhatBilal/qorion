# EXP-005 follow-up of 2026-12-05: the node's leaf cache

* Harness commit `9ae4fe1` (clean tree), which adds the leaf cache to `qorion-state`;
  `exp005 run --profile followup` (the large cases only). Same machine and conditions as
  `../2026-12-05/`: frequency not fixed, busiest-CPU median 4.47–4.50 GHz, up to 96 °C,
  throttle events in every job (up to 4 600 core events for Ed25519 / 1M).
* `root_full` is the full recomputation (`State::root_uncached`), the same quantity as the
  first run's full root; `root_cached` is `State::root`; `execute_block` now uses the cache.
