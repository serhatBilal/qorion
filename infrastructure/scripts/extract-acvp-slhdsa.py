#!/usr/bin/env python3
"""Extract QORION's SLH-DSA parameter sets from NIST ACVP-Server vector files.

Usage: extract-acvp-slhdsa.py ACVP_JSON_FILES_DIR OUT_DIR

Reads gen-val/json-files/SLH-DSA-{keyGen,sigVer}-FIPS205/{prompt,expectedResults}.json from a
checkout (or download) of https://github.com/usnistgov/ACVP-Server and writes, for the
parameter sets SLH-DSA-SHA2-192s and -192f only:
  slh-dsa-sha2-192-keygen.json : keyGen tests with inputs (skSeed, skPrf, pkSeed) and expected
                                 (sk, pk) merged per test;
  slh-dsa-sha2-192-sigver.json : sigVer tests of the external interface, pure (no pre-hash)
                                 mode, with the expected testPassed merged per test.
Values are copied unchanged; only groups/tests are selected and prompt/expected merged.
The output records the SHA-256 of every input file.
"""
import hashlib
import json
import sys
from pathlib import Path

SETS = {"SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f"}


def load(path: Path):
    data = path.read_bytes()
    return json.loads(data), hashlib.sha256(data).hexdigest()


def merge(prompt, expected, keep_group):
    exp = {(g["tgId"], t["tcId"]): t for g in expected["testGroups"] for t in g["tests"]}
    groups = []
    for g in prompt["testGroups"]:
        if not keep_group(g):
            continue
        tests = [{**t, **{k: v for k, v in exp[(g["tgId"], t["tcId"])].items() if k != "tcId"}} for t in g["tests"]]
        groups.append({**{k: v for k, v in g.items() if k != "tests"}, "tests": tests})
    return groups


def main() -> None:
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    for kind, keep in [
        ("keyGen", lambda g: g["parameterSet"] in SETS),
        ("sigVer", lambda g: g["parameterSet"] in SETS and g.get("signatureInterface") == "external" and g.get("preHash") == "pure"),
    ]:
        d = src / f"SLH-DSA-{kind}-FIPS205"
        (p, hp), (e, he) = load(d / "prompt.json"), load(d / "expectedResults.json")
        doc = {
            "notice": "Derived from NIST ACVP-Server test vectors (NIST-developed software, see README in this directory). "
                      "Modified by the QORION project: selected SLH-DSA-SHA2-192s/192f groups"
                      + (" (external interface, pure mode)" if kind == "sigVer" else "")
                      + " and merged prompt with expected results; values unchanged.",
            "source": f"usnistgov/ACVP-Server gen-val/json-files/SLH-DSA-{kind}-FIPS205",
            "sha256": {"prompt.json": hp, "expectedResults.json": he},
            "vsId": p.get("vsId"),
            "revision": p.get("revision"),
            "testGroups": merge(p, e, keep),
        }
        name = f"slh-dsa-sha2-192-{kind.lower()}.json"
        (out / name).write_text(json.dumps(doc, indent=1) + "\n")
        print(name, sum(len(g["tests"]) for g in doc["testGroups"]), "tests")


if __name__ == "__main__":
    main()
