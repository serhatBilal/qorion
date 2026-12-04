# Third-party test vectors

Copied unmodified; both sources are Apache-2.0 (licence files alongside). Used by
`tests/ed25519_vectors.rs` (EXP-002).

| file | source | upstream commit | SHA-256 |
|---|---|---|---|
| `ed25519-speccheck/cases.json` | https://github.com/novifinancial/ed25519-speccheck (Chalkias, Garillot, Nikolaenko, *Taming the many EdDSAs*, SSR 2020) | `5e4bfc4542293286e9ad3cb2b805badee00503de` (2020-10-12) | `08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450` |
| `wycheproof/ed25519_test.json` | https://github.com/C2SP/wycheproof `testvectors_v1/` | `a3d5d1423f2592d6646836a45a21a1b209da9f4d` (2026-10-23) | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |

speccheck case semantics (from its README): 0 small-order A and R, S = 0; 1 small A; 2 small
R; 3 mixed-order A and R (valid under both equations); 4 valid cofactored only; 5 valid
cofactored only if 8h is pre-reduced; 6 S > L; 7 S ≫ L; 8/9 non-canonical R (reduced / not
reduced for hashing); 10/11 non-canonical A (reduced / not reduced for hashing).
