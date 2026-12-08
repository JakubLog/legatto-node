#!/usr/bin/env python3
"""Stand-in for `openssl` (>= 3.5) in release tests on hosts without ML-DSA (Ubuntu 24.04:
OpenSSL 3.0). Implements exactly the calls of release/lib/relcore.py and the tests:

  list -signature-algorithms
  genpkey -algorithm ML-DSA-65 [-pkeyopt hexseed:<64 hex>] [-out FILE]
  pkey -in FILE -pubout -outform DER
  pkeyutl -sign -inkey FILE -in DOC -pkeyopt context-string:<ctx>

Keys are PKCS#8 PEM in the seed-only form (RFC 9881), which OpenSSL reads too;
the "both" form OpenSSL writes is accepted. Signing is the deterministic
test signer tests/updater/lib/mldsa_sign.py (byte-identical to
`openssl pkeyutl -pkeyopt deterministic:1`). fixture.openssl() picks a real
OpenSSL with ML-DSA-65 when there is one.
"""

import base64
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "updater", "lib"))
import mldsa_sign  # noqa: E402

ALG_ID = bytes.fromhex("300b0609608648016503040312")          # id-ml-dsa-65
SPKI_PREFIX = bytes.fromhex("308207b2") + ALG_ID + bytes.fromhex("038207a100")
SEED_ONLY_PREFIX = bytes.fromhex("3034020100") + ALG_ID + bytes.fromhex("04228020")


def fail(msg):
    sys.stderr.write("fake openssl: %s\n" % msg)
    sys.exit(1)


def opts(args):
    out, i = {"pkeyopt": []}, 0
    while i < len(args):
        if args[i] in ("-pubout", "-sign"):
            out[args[i][1:]] = True
            i += 1
        elif args[i].startswith("-") and i + 1 < len(args):
            if args[i] == "-pkeyopt":
                out["pkeyopt"].append(args[i + 1])
            else:
                out[args[i][1:]] = args[i + 1]
            i += 2
        else:
            fail("unsupported argument %r" % args[i])
    return out


def read(path):
    with open(path, "rb") as f:
        return f.read()


def seed_of(pem):
    body = b"".join(line for line in pem.splitlines() if line and not line.startswith(b"-----"))
    der = base64.b64decode(body)
    if der.startswith(SEED_ONLY_PREFIX) and len(der) == len(SEED_ONLY_PREFIX) + 32:
        return der[len(SEED_ONLY_PREFIX):]
    marker = ALG_ID + bytes.fromhex("04820fea30820fe60420")      # "both": SEQUENCE { seed, expandedKey }
    pos = der.find(marker)
    if pos < 0:
        fail("not an ML-DSA-65 private key with a seed")
    return der[pos + len(marker):pos + len(marker) + 32]


def main(argv):
    if argv[:2] == ["list", "-signature-algorithms"]:
        print("  { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ fake")
        return 0
    cmd, o = argv[0], opts(argv[1:])
    if cmd == "genpkey":
        if o.get("algorithm") != "ML-DSA-65":
            fail("only ML-DSA-65")
        seed = os.urandom(32)
        for p in o["pkeyopt"]:
            if p.startswith("hexseed:"):
                seed = bytes.fromhex(p[len("hexseed:"):])
        b64 = base64.b64encode(SEED_ONLY_PREFIX + seed).decode()
        b64 = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
        pem = "-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n" % b64
        if o.get("out"):
            with open(o["out"], "w") as f:
                f.write(pem)
        else:
            sys.stdout.write(pem)
        return 0
    if cmd == "pkey" and o.get("pubout") and o.get("outform") == "DER":
        key = mldsa_sign.SigningKey(seed_of(read(o["in"])))
        sys.stdout.buffer.write(SPKI_PREFIX + key.public)
        return 0
    if cmd == "pkeyutl" and o.get("sign"):
        ctx = b""
        for p in o["pkeyopt"]:
            if p.startswith("context-string:"):
                ctx = p[len("context-string:"):].encode()
        key = mldsa_sign.SigningKey(seed_of(read(o["inkey"])))
        sys.stdout.buffer.write(key.sign(read(o["in"]), ctx))
        return 0
    fail("unsupported command %r" % " ".join(argv))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
