# Third-party test vectors

Shared by the provider test suites. Wycheproof and speccheck files are copied unmodified
(Apache-2.0, licence files alongside). The ACVP files are a derived selection (see below).

| file | used by | source | upstream commit | SHA-256 |
|---|---|---|---|---|
| `ed25519-speccheck/cases.json` | `qorion-crypto-provider-aws-lc/tests/ed25519_vectors.rs` (EXP-002) | https://github.com/novifinancial/ed25519-speccheck (Chalkias, Garillot, Nikolaenko, *Taming the many EdDSAs*, SSR 2020) | `5e4bfc4542293286e9ad3cb2b805badee00503de` (2020-10-12) | `08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450` |
| `wycheproof/ed25519_test.json` | same | https://github.com/C2SP/wycheproof `testvectors_v1/` | `a3d5d1423f2592d6646836a45a21a1b209da9f4d` (2026-10-23) | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `wycheproof/mldsa_65_verify_test.json` | `qorion-crypto-provider-aws-lc/tests/pqc_vectors.rs` | Wycheproof `testvectors_v1/` | `20b256949ea8` (2026-10-12) | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `wycheproof/mldsa_65_sign_seed_test.json` | same | Wycheproof | `20b256949ea8` (2026-10-12) | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| `wycheproof/mlkem_768_keygen_seed_test.json` | same | Wycheproof | `fca0d3ba9f12` (2026-01-05) | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `wycheproof/mlkem_768_test.json` | same | Wycheproof | `3fa63dd0344a` (2026-09-02) | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `wycheproof/mlkem_768_encaps_test.json` | same | Wycheproof | `7a87c8699e57` (2026-06-06) | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `acvp/slh-dsa-sha2-192-keygen.json` | `pqc_vectors.rs` | NIST ACVP-Server `gen-val/json-files/SLH-DSA-keyGen-FIPS205` | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) | input hashes inside the file |
| `acvp/slh-dsa-sha2-192-sigver.json` | `pqc_vectors.rs`, `qorion-crypto-provider-rust/tests/slh_dsa_acvp.rs` | NIST ACVP-Server `gen-val/json-files/SLH-DSA-sigVer-FIPS205` | same | input hashes inside the file |

Wycheproof commit ids are abbreviated (12 hex digits); the file hashes pin the content.

## ACVP files (derived, modified)

Produced by `infrastructure/scripts/extract-acvp-slhdsa.py` from the upstream
`prompt.json` + `expectedResults.json` (the full sigVer prompt is 30 MB). Modification, by the
QORION project on 2026-12-04: only the SLH-DSA-SHA2-192s/192f groups are kept (sigVer:
external interface, pure mode only), and each test's expected result is merged into it.
Values are unchanged. Each file records the SHA-256 of both inputs. Re-create with:

```sh
python3 -I infrastructure/scripts/extract-acvp-slhdsa.py <ACVP-Server>/gen-val/json-files test-vectors/acvp
```

Source acknowledgement, as the ACVP-Server licence requires: these vectors come from the
National Institute of Standards and Technology (NIST), ACVP-Server, provided "AS IS" with the
following notice:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and
> distribute copies of the software in any medium, provided that you keep intact this entire
> notice. You may improve, modify, and create derivative works of the software or any portion
> of the software, and you may copy and distribute such modifications or works. Modified works
> should carry a notice stating that you changed the software and should note the date and
> nature of any such change. Please explicitly acknowledge the National Institute of Standards
> and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND,
> EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE
> IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND
> DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE
> UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR
> MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING
> BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the
> software and you assume all risks associated with its use, including but not limited to the
> risks and costs of program errors, compliance with applicable laws, damage to or loss of data,
> programs or equipment, and the unavailability or interruption of operation. This software is
> not intended to be used in any situation where a failure could cause risk of injury or damage
> to property. The software developed by NIST employees is not subject to copyright protection
> within the United States.

Passing these vectors is a correctness check of the implementations through QORION's
interfaces. It is not a CAVP validation and implies no FIPS status.

## speccheck case semantics

From its README: 0 small-order A and R, S = 0; 1 small A; 2 small R; 3 mixed-order A and R
(valid under both equations); 4 valid cofactored only; 5 valid cofactored only if 8h is
pre-reduced; 6 S > L; 7 S ≫ L; 8/9 non-canonical R (reduced / not reduced for hashing);
10/11 non-canonical A (reduced / not reduced for hashing).
