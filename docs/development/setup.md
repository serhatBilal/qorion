# Development setup

Tested on Ubuntu 24.04.5 LTS.

* rustup; the toolchain is pinned by `rust-toolchain.toml` (1.97.1, with clippy and rustfmt) and
  installed automatically by rustup on first use. The system default toolchain is not changed.
* For `aws-lc-rs` (AWS-LC C library): `cmake` and a C compiler (`clang` or `gcc`). Already
  present on the development machine (cmake 3.28.3, clang 18.1.3, gcc 13.3.0); otherwise
  `sudo apt install cmake clang` (a system change: ask the maintainer first).
* Security tooling (installed per user in `~/.cargo/bin`):
  `cargo install --locked cargo-audit cargo-deny` (M0: cargo-audit 0.23.0, cargo-deny 0.22.3).
* Fuzzing (M1): a nightly toolchain (`rustup toolchain install nightly --profile minimal`) and
  `cargo install --locked cargo-fuzz@0.13.2`, both user-level. Nightly is used only inside
  `fuzz/`; the workspace stays on the pinned stable toolchain.
* Not installed yet: `protoc`
  (needed only when Protobuf network messages are introduced, M3).

```sh
infrastructure/scripts/check.sh   # fmt, clippy, tests, audit, deny
```
