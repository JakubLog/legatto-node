#!/usr/bin/env python3
"""Regenerates tests/pq/fixtures/acvp-ml-dsa-65.json from the NIST ACVP-Server
vectors at a pinned commit. Manual step, not part of tests/pq/run.sh.

Keeps the ML-DSA-65 groups of ML-DSA-keyGen-FIPS204 (seed -> pk) and of
ML-DSA-sigVer-FIPS204 that legatto_pq covers: external/pure (with context),
internal (M' given) and internal with external mu. Pre-hash groups are left
out (legatto uses pure ML-DSA only). Private keys are dropped.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"  # usnistgov/ACVP-Server master, 2026-12-06
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files/" % COMMIT
FILES = {"keygen": "ML-DSA-keyGen-FIPS204/internalProjection.json",
         "sigver": "ML-DSA-sigVer-FIPS204/internalProjection.json"}
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "acvp-ml-dsa-65.json")


def fetch(path: str) -> tuple:
    with urllib.request.urlopen(BASE + path, timeout=60) as r:
        raw = r.read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def main() -> None:
    keygen, keygen_sha = fetch(FILES["keygen"])
    sigver, sigver_sha = fetch(FILES["sigver"])
    out = {
        "source": {"repo": "https://github.com/usnistgov/ACVP-Server", "commit": COMMIT,
                   "files": {FILES["keygen"]: keygen_sha, FILES["sigver"]: sigver_sha}},
        "keygen": [], "sigver": [],
    }
    for group in keygen["testGroups"]:
        if group["parameterSet"] == "ML-DSA-65":
            out["keygen"] += [{"tcId": t["tcId"], "seed": t["seed"], "pk": t["pk"]} for t in group["tests"]]
    for group in sigver["testGroups"]:
        if group["parameterSet"] != "ML-DSA-65" or group["preHash"] == "preHash":
            continue
        kind = "external" if group["signatureInterface"] == "external" else (
            "internal-mu" if group["externalMu"] else "internal")
        for t in group["tests"]:
            case = {"tcId": t["tcId"], "interface": kind, "testPassed": t["testPassed"], "reason": t["reason"],
                    "pk": t["pk"], "signature": t["signature"]}
            if kind == "internal-mu":
                case["mu"] = t["mu"]
            else:
                case["message"] = t["message"]
            if kind == "external":
                case["context"] = t["context"]
            out["sigver"].append(case)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
        f.write("\n")
    print("wrote %s: %d keyGen, %d sigVer cases" % (OUT, len(out["keygen"]), len(out["sigver"])))


if __name__ == "__main__":
    main()
