# ADR-0002: Pinned Rust toolchain 1.97.1, edition 2024

Status: Accepted (M0, 2026-12-04)

## Context
The machine's default toolchain is 1.86.0. The selected cryptographic crates require Rust 1.87
(`ml-dsa`, `slh-dsa`, `ml-kem` 0.x) and edition 2024 requires 1.85. Reproducible builds and
comparable benchmarks need a fixed compiler.

## Decision
`rust-toolchain.toml` pins `1.97.1` (the newest stable installed, 2026-07-14) with `clippy` and
`rustfmt`. The pin is repository-local; the system default is not changed. Workspace
`rust-version = "1.97"`, edition 2024.

## Consequences
* Every build in the repository uses the same compiler; EXP-001 records the exact `rustc -vV`.
* Upgrading the compiler is a deliberate change (new ADR or ADR amendment, re-run benchmarks).
