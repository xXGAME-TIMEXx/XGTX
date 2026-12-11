#!/usr/bin/env python3
"""Verify corrected NIST ACVP ML-DSA-65 sample decisions with XGTX's provider."""

import json
import subprocess
import sys


def payload(path):
    value = json.load(open(path, encoding="utf-8"))
    if isinstance(value, list):
        value = next(item for item in value if isinstance(item, dict) and "testGroups" in item)
    return value


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: run_nist_acvp.py VERIFIER PROMPT EXPECTED")
    verifier, prompt_path, expected_path = sys.argv[1:]
    prompt = payload(prompt_path)
    expected = payload(expected_path)
    decisions = {
        test["tcId"]: bool(test["testPassed"])
        for group in expected["testGroups"] for test in group["tests"]
    }
    checked = valid = invalid = 0
    for group in prompt["testGroups"]:
        if (group.get("parameterSet") != "ML-DSA-65"):
            continue
        if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
            continue
        group_pk = group.get("pk")
        for test in group["tests"]:
            pk = test.get("pk", group_pk)
            message = test.get("message")
            signature = test.get("signature")
            context = test.get("context", "")
            if not pk or message is None or not signature or test["tcId"] not in decisions:
                continue
            result = subprocess.run([verifier, pk, message, signature, context],
                                    stdout=subprocess.DEVNULL).returncode == 0
            expected_result = decisions[test["tcId"]]
            if result != expected_result:
                raise SystemExit("NIST ACVP mismatch at tcId {}".format(test["tcId"]))
            checked += 1
            valid += expected_result
            invalid += not expected_result
    if checked == 0 or valid == 0 or invalid == 0:
        raise SystemExit("NIST ACVP selection did not cover valid and invalid ML-DSA-65 cases")
    print("NIST ACVP ML-DSA-65: {} decisions matched ({} valid, {} invalid)".format(
        checked, valid, invalid))


if __name__ == "__main__":
    main()
