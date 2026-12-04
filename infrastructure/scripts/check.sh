#!/usr/bin/env bash
# All local quality gates. Exits non-zero on the first failure.
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo audit
cargo deny check
echo "all checks passed"
