# Release process

QORION has no releases. Before the first tagged pre-release:

1. All checks pass (`infrastructure/scripts/check.sh`) on the pinned toolchain.
2. CHANGELOG entry; version bump in `[workspace.package]`.
3. Reproducible build check: two clean builds of the same commit produce identical artefacts
   (procedure to be defined with the first binary, M2).
4. Signed git tag.
5. No production network, token or mainnet release without an independent external security
   review (`SECURITY.md`).
