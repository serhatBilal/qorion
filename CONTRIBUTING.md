# Contributing to QORION

**The project is closed (2026-12-05): contributions are not reviewed or merged.** Fork it
if you want to continue. The rules below describe how it was built.

QORION values correctness and security over speed of development.

## Before you start
* Read `docs/architecture/overview.md`, the ADRs in `docs/adr/` and the threat model.
* Discuss significant changes in an issue first. Architectural changes need an ADR; protocol
  changes need an RFC (`docs/rfc/`).

## Rules
1. No cryptographic primitives written from scratch; no invented algorithms.
2. No new dependency without justification (ADR-0009); cryptographic crates are exact-pinned.
3. Consensus-critical data uses the canonical binary encoding, never JSON/serde.
4. Library code must not panic on untrusted input (enforced by clippy lints).
5. Never log secrets; secret types stay non-`Clone` with redacted `Debug`.
6. Every behaviour change comes with tests, including negative tests for security-relevant code.
7. Performance claims need reproducible measurements (raw data, environment, commands).
8. Do not describe anything as "quantum-proof", audited or certified.

## Workflow
```sh
infrastructure/scripts/check.sh   # must pass before a pull request
```
Commit messages: imperative mood, one logical change per commit. By contributing you agree that
your contributions are licensed under the Apache License 2.0.

## Code of conduct
See `CODE_OF_CONDUCT.md`.
