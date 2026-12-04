# ADR-0001: Cargo workspace monorepo; only the current milestone's crates exist

Status: Accepted (M0, 2026-12-04)

## Context
The specification describes ~16 library crates, 4 applications and 4 experiments. Creating them
all up front would produce empty or placeholder crates, which the specification forbids, and
would fix boundaries before the requirements behind them are understood.

## Decision
* One Cargo workspace (`resolver = "3"`), crates under `crates/`, applications under `apps/`,
  experiments under `experiments/`, documentation under `docs/`.
* A crate is created in the milestone that first needs it. M0 contains `qorion-crypto`,
  `qorion-crypto-provider-rust`, `qorion-crypto-provider-aws-lc` and the EXP-001 harness.
* The intended structure and the milestone in which each crate appears are documented in
  `docs/architecture/overview.md`.

## Consequences
* No crate pretends to provide functionality it does not have.
* Later milestones add crates; their boundaries are reviewed then (new ADRs where needed).
