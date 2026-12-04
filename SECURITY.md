# Security policy

## Status
QORION is pre-alpha research software. It has **not** been audited. Do not use it to protect
real assets. No production network or mainnet will be released without an independent external
security review.

## Reporting a vulnerability
Please report vulnerabilities **privately**: use GitHub's private vulnerability reporting
("Security" → "Report a vulnerability") on the QORION repository. Do not open a public issue.
(The repository is not public yet; until it is, contact the maintainer through the private
repository.)

Include: affected component and commit, description, reproduction steps or proof of concept,
and impact. Expect an acknowledgement within 7 days. Please allow time for a fix before public
disclosure; we will credit reporters unless they prefer otherwise.

Vulnerabilities in upstream libraries (RustCrypto, ed25519-dalek, AWS-LC) should also be
reported to their maintainers.

## Scope
In scope: everything in this repository, including documentation that makes security claims.
The threat model and known gaps are in `docs/security/threat-model.md`.

## Practices
`cargo audit`, `cargo deny`, conformance and negative tests for every provider, differential
testing between independent implementations, zeroization of secrets, no secrets in logs or
errors, strict canonical decoding. Planned: fuzzing, known-answer tests (ACVP, Wycheproof),
constant-time analysis.
