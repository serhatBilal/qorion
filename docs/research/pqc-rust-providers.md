# Research: Rust post-quantum signature/KEM implementations (survey of 2026-12-04)

Method: crates.io API metadata (latest version, last update, downloads, MSRV, license), crate
source and changelogs from the downloaded packages, `cargo audit` against the RustSec database
(1597 advisories loaded on 2026-12-04). Nothing here is an audit.

## Candidates

| crate | version | updated | downloads | MSRV | license | algorithms | notes |
|---|---|---|---:|---|---|---|---|
| `ml-dsa` (RustCrypto) | 0.1.2 | 2026-10-31 | 7.3 M | 1.87 | Apache-2.0/MIT | ML-DSA-44/65/87 | pure Rust; "never been independently audited"; 0.1.2 changelog: constant-time fixes, zeroize SHAKE state, error instead of panic on rejection-sampling exhaustion, ACVP + Wycheproof tests in repo |
| `slh-dsa` (RustCrypto) | 0.2.0 | 2026-12-03 | 1.9 M | 1.87 | Apache-2.0/MIT | all 12 FIPS 205 sets | "never been independently audited"; `alloc` feature alone does not compile (needs default features) |
| `ml-kem` (RustCrypto) | 0.3.4 | 2026-10-31 | 19.9 M | 1.87 | Apache-2.0/MIT | ML-KEM-512/768/1024 | seed (d‖z) key form supported |
| `ed25519-dalek` | 3.0.0 | 2026-07-06 | 304 M | 1.85 | BSD-3 | Ed25519 | `verify_strict`; widely deployed |
| `aws-lc-rs` | 1.19.0 | 2026-10-28 | 352 M | 1.71 | ISC/Apache-2.0 | Ed25519, ML-DSA (stable API since 1.18), ML-KEM | C (AWS-LC) via bindings; needs cmake + C compiler; FIPS mode only with `fips` feature and specific validated versions; no SLH-DSA; ML-KEM key import from expanded form only |
| `fips204`/`fips205`/`fips203` | 0.5.0 | 2026-10-23 | 1.8 M / 0.9 M / 1.0 M | 1.85 | MIT/Apache-2.0 | ML-DSA / SLH-DSA / ML-KEM | pure Rust, independent code base: candidate third implementation for differential tests |
| `libcrux-ml-dsa` | 0.0.12 | 2026-11-19 | 0.46 M | – | Apache-2.0 | ML-DSA | upstream states parts are formally verified (hax); pre-1.0 |
| `pqcrypto-mldsa` | 0.1.2 | 2025-08-05 | 0.5 M | – | MIT/Apache-2.0 | ML-DSA | bindings to PQClean C code; not updated for 16 months |
| `oqs` | 0.11.0 | 2025-05-01 | 0.3 M | – | MIT/Apache-2.0 | many | bindings to liboqs, which its authors describe as for prototyping/experimentation |

## Findings used in M0
* Both selected providers derive **identical public keys from the same seed** for Ed25519 and
  ML-DSA-65, cross-verify each other's signatures on 0 B–16 KiB messages, and agree on rejecting
  24 single-bit-tampered signatures (12 per algorithm) (test `differential.rs`).
* `aws-lc-rs` signs ML-DSA in hedged mode (two signatures of the same message differ; test).
* ML-KEM-768 interoperates in both directions between `ml-kem` and `aws-lc-rs`.
* `cargo audit`: no advisories for the 69 locked crates on 2026-12-04.

## Not yet done (required before a production choice)
* Review FIPS 203/204/205 errata and NIST implementation guidance; check each provider against it.
* Run NIST ACVP vectors and Wycheproof vectors against each provider through QORION's interface.
* Constant-time analysis (e.g. dudect-style tests) of the selected implementations.
* Track upstream security advisories (GitHub advisories of RustCrypto/signatures, aws-lc).

## References
* NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, Aug 2024. https://csrc.nist.gov/pubs/fips/203/final
* NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, Aug 2024. https://csrc.nist.gov/pubs/fips/204/final
* NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard*, Aug 2024. https://csrc.nist.gov/pubs/fips/205/final
* RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, 2017. https://www.rfc-editor.org/rfc/rfc8032
* K. Chalkias, F. Garillot, V. Nikolaenko, *Taming the many EdDSAs*, SSR 2020.
* IETF LAMPS, *Composite ML-DSA for use in X.509 PKI and CMS* (draft-ietf-lamps-pq-composite-sigs).
* IETF PQUIP, *Hybrid signature spectrums* (draft-ietf-pquip-hybrid-signature-spectrums).
* NIST ACVP server test vectors: https://github.com/usnistgov/ACVP-Server
* Project Wycheproof: https://github.com/C2SP/wycheproof
* RustCrypto signatures: https://github.com/RustCrypto/signatures ; KEMs: https://github.com/RustCrypto/KEMs
* aws-lc-rs: https://github.com/aws/aws-lc-rs
* CometBFT specification (consensus research reference for later milestones): https://github.com/cometbft/cometbft/tree/main/spec
