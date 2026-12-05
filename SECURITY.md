# Security policy

## Status
**The project is closed and not maintained (2026-12-05).** QORION is pre-alpha research
software. It has **not** been audited. Do not use it to protect real assets. No network, token
or release will follow.

## Reporting a vulnerability
There is no maintainer who will fix vulnerabilities. If you reuse this code, you are
responsible for its security. If you still want to report something, use GitHub's private
vulnerability reporting ("Security" → "Report a vulnerability") rather than a public issue;
no reply or fix is promised.

Vulnerabilities in upstream libraries (RustCrypto, ed25519-dalek, AWS-LC, rustls) should be
reported to their maintainers.

## Scope
In scope: everything in this repository, including documentation that makes security claims.
The threat model and known gaps are in `docs/security/threat-model.md`.

## Practices
`cargo audit`, `cargo deny`, conformance and negative tests for every provider, differential
testing between independent implementations, zeroization of secrets, no secrets in logs or
errors, strict canonical decoding, fuzzing, known-answer tests (ACVP, Wycheproof). Never done:
constant-time analysis.
