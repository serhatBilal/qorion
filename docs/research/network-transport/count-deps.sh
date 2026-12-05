#!/usr/bin/env bash
# Rebuilds the dependency comparison of docs/research/network-transport.md in a temporary
# directory: crates in each option's tree, crates new to the QORION workspace, and their lines
# of Rust. Needs network access to crates.io. Usage: count-deps.sh [path/to/qorion/Cargo.lock]
set -euo pipefail
lock=$(realpath "${1:-$(dirname "$0")/../../../Cargo.lock}")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
reg=$(echo ~/.cargo/registry/src/index.crates.io-*/)
mk() { cargo new -q --bin --name "cmp-$1" "$tmp/$1"; printf '%s\n' "${@:2}" >>"$tmp/$1/Cargo.toml"; }
mk libp2p 'libp2p = { version = "=0.57.1", features = ["tokio", "tcp", "quic", "tls", "noise", "yamux", "gossipsub", "request-response", "identify", "macros", "ed25519"] }' 'tokio = { version = "1", features = ["rt", "macros", "net"] }'
mk quinn 'quinn = { version = "=0.11.12", default-features = false, features = ["runtime-tokio", "rustls-aws-lc-rs", "log"] }' 'rustls = { version = "=0.23.48", default-features = false, features = ["aws_lc_rs", "std"] }' 'tokio = { version = "1", features = ["rt", "macros", "net"] }'
mk rustls 'rustls = { version = "=0.23.48", default-features = false, features = ["aws_lc_rs", "std"] }'
have=$(awk '/^name = /{n=$3} /^version = /{print n"-"$3}' "$lock" | tr -d '"' | sort -u)
for n in libp2p quinn rustls; do
  pk=$(cd "$tmp/$n" && cargo +1.97.1 tree -q -e normal --prefix none | sed 's/ (\*)//' | sort -u \
       | awk '{print $1"-"substr($2,2)}' | grep -v "^cmp-$n-")
  new=$(comm -23 <(echo "$pk" | sort) <(echo "$have"))
  lines=0
  for p in $new; do
    [ -d "$reg/$p/src" ] && lines=$((lines + $(find "$reg/$p/src" -name '*.rs' -print0 | xargs -0 cat | wc -l)))
  done
  echo "$n: $(echo $pk | wc -w) crates in tree, $(echo $new | wc -w) new to the workspace, $lines lines of Rust in the new ones"
done
