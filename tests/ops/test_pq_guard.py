"""tests/ops: post-quantum guard — no classical-only key exchange in production code.

Contract 3 is a clean cutover (docs/SECURITY.md §9): the form envelope is LGF2
(X-Wing + HS1), the black box, export and recovery pack use age post-quantum
recipients (age1pq1…) only. This guard fails when production code reintroduces
what the cutover removed:

  sealed-box      libsodium sealed box (crypto_box_seal, LGF1 browser encryption)
  age-classic     a classical age X25519 recipient or identity (age1 + 58 Bech32
                  characters, a regex for it such as age1[0-9a-z]{58}, AGE-SECRET-KEY-1)
  x25519-dh       a bare X25519 key agreement (x25519.getSharedSecret, crypto_scalarmult,
                  X25519PrivateKey, an 'x25519' key type); X-Wing (ml_kem768_x25519),
                  x25519mlkem768 and mlkem768x25519 are hybrids and stay allowed
  lgf1-names      the LGF1 key names (form_x25519, selftest_ed25519, OFFICE_X25519_PUB …)

Scope: every file git tracks (or would track) in this repository, minus tests,
fixtures and documentation, which name the old formats on purpose. Exceptions
go into ALLOWLIST with a reason; an entry that no longer matches fails the
guard, so the list cannot rot. Runs on the host (git, python3 >= 3.9), no Docker.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

REPO = Path(os.environ.get("REPO", Path(__file__).resolve().parents[2]))

PATTERNS: Dict[str, re.Pattern] = {
    "sealed-box": re.compile(r"crypto_box_seal|sealed[_-]?box", re.I),
    "age-classic": re.compile(
        r"age1\["                                          # a regex for age1… keys: age1[0-9a-z]{58}
        r"|\bage1(?!pq1)[02-9ac-hj-np-z]{58}(?![0-9a-z])"  # a literal X25519 recipient
        r"|AGE-SECRET-KEY-1"),                             # a classical identity (PQ: AGE-SECRET-KEY-PQ-1)
    "x25519-dh": re.compile(
        r"\bx25519\s*\.\s*(?:getSharedSecret|scalarMult|scalarMultBase)\b"
        r"|\bcrypto_scalarmult\b|\bX25519Private(?:Key)?\b|\bdef\s+x25519\b"
        r"|['\"]x25519['\"]"),
    "lgf1-names": re.compile(r"form[-_]x25519|selftest[-_]ed25519|office[-_]x25519|x25519[-_]pub", re.I),
}

# (path relative to the repo, pattern id) -> reason. Keep it empty unless a
# production file must name a classical primitive (e.g. a refusal message).
ALLOWLIST: Dict[Tuple[str, str], str] = {}

NOT_PRODUCTION_DIRS = {"tests", "test", "__tests__", "fixtures", "docs"}
NOT_PRODUCTION_SUFFIXES = (".md", ".test.ts", ".spec.ts", ".test.js", ".spec.js")
MAX_BYTES = 4 << 20


def production(rel: str) -> bool:
    parts = rel.split("/")
    if any(p in NOT_PRODUCTION_DIRS for p in parts[:-1]):
        return False
    return not rel.endswith(NOT_PRODUCTION_SUFFIXES)


def repo_files(root: Path) -> List[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "-z"],
                         check=True, capture_output=True).stdout
    return sorted(f for f in out.decode("utf-8").split("\0") if f)


def scan(root: Path, files: Iterable[str]) -> List[Tuple[str, int, str, str]]:
    """(path, line, pattern id, line text) of every hit in the production files."""
    hits = []
    for rel in files:
        path = root / rel
        if not production(rel) or path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue  # binary
        for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            for pid, rx in PATTERNS.items():
                if rx.search(line):
                    hits.append((rel, n, pid, line.strip()[:160]))
    return hits


class Patterns(unittest.TestCase):
    """Every pattern catches what it is for and leaves the hybrids alone."""

    CATCH = {
        "sealed-box": ["sodium.crypto_box_seal(msg, pk)", "import { seal } from './sealedbox';",
                       "from nacl.public import SealedBox"],
        "age-classic": [r're.compile(r"^age1[0-9a-z]{58}$")', r'AGE_RE = re.compile(r"^age1[0-9a-z]{20,}$")',
                        "pattern: ^age1[02-9ac-hj-np-z]{58}$", "recipient: age1" + "q" * 58,
                        "AGE-SECRET-KEY-1" + "Q" * 58],
        "x25519-dh": ["const ss = x25519.getSharedSecret(sk, pk);", "x25519 . scalarMult(a, b)",
                      "crypto_scalarmult(q, n, p)", "X25519PrivateKey.generate()", "def x25519(k, u):",
                      "generateKeyPairSync('x25519')", 'if key["alg"] == "x25519":'],
        "lgf1-names": ["CRED_FORM_X25519 = 'legatto-form-x25519'", "legatto-selftest-ed25519",
                       "OFFICE_X25519_PUB", "SELFTEST_ED25519_PUB", "form_x25519", "x25519_pub"],
    }
    KEEP = [
        "import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';",
        "legatto_tls_curves: [x25519mlkem768]", "groups X25519MLKEM768",
        "legatto_sshd_kex_preferred: [mlkem768x25519-sha256, sntrup761x25519-sha512]",
        r'RECIPIENT_RE = re.compile(r"^age1pq1[02-9ac-hj-np-z]{1952}$")', "age1pq1" + "q" * 1952,
        r'IDENTITY_RE = re.compile(r"^AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]{58}$")',
        "age1yubikey1" + "q" * 59, "-> mlkem768x25519 ", "hybrid ML-KEM-768 + X25519 recipients",
        "legatto-form-key", "legatto-selftest-key", "OFFICE_FORM_PUB", "SELFTEST_PUB", "ed25519.verify(pk, m, s)",
    ]

    def test_catches(self) -> None:
        for pid, lines in self.CATCH.items():
            for line in lines:
                with self.subTest(pattern=pid, line=line[:60]):
                    self.assertRegex(line, PATTERNS[pid])

    def test_hybrids_pass(self) -> None:
        for line in self.KEEP:
            for pid, rx in PATTERNS.items():
                with self.subTest(pattern=pid, line=line[:60]):
                    self.assertIsNone(rx.search(line))


class Scope(unittest.TestCase):
    def test_production_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = "seal = sodium.crypto_box_seal(m, pk)\n"
            files = {"sbin/legatto-x": bad, "worker/src/crypto.ts": "ok\n" + bad, "contract/contract.yml": bad,
                     "tests/ops/test_x.py": bad, "worker/test/x.test.ts": bad, "site/fixtures/v.json": bad,
                     "docs/SECURITY.md": bad, "README.md": bad, "release/x.test.ts": bad}
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text)
            (root / "bin.dat").write_bytes(b"\0" + bad.encode())
            os.symlink("sbin/legatto-x", root / "link")
            hits = scan(root, list(files) + ["bin.dat", "link"])
            self.assertEqual([(h[0], h[1], h[2]) for h in hits],
                             [("sbin/legatto-x", 1, "sealed-box"), ("worker/src/crypto.ts", 2, "sealed-box"),
                              ("contract/contract.yml", 1, "sealed-box")])

    def test_repository_scope_covers_the_crypto_code(self) -> None:
        files = [f for f in repo_files(REPO) if production(f)]
        for rel in ("sbin/legatto_age.py", "sbin/legatto-lockdown", "sbin/legatto-export", "sbin/legatto-recovery-pack",
                    "site-publisher/sbin/legatto_publicsite/envelope.py", "site-publisher/sbin/legatto_publicsite/hs1.py",
                    "site-publisher/sbin/legatto_publicsite/intake.py", "worker/src/crypto.ts",
                    "updater/legatto_update/pqsig.py", "release/lib/relcore.py", "contract/contract.yml"):
            self.assertIn(rel, files)
        self.assertFalse([f for f in files if f.startswith(("tests/", "docs/"))])


class Repository(unittest.TestCase):
    def test_no_classical_key_exchange_in_production_code(self) -> None:
        hits = scan(REPO, repo_files(REPO))
        unexpected = [h for h in hits if (h[0], h[2]) not in ALLOWLIST]
        self.assertEqual(unexpected, [], "classical-only crypto in production code (docs/SECURITY.md §9):\n"
                         + "\n".join("%s:%d: [%s] %s" % h for h in unexpected))
        stale = sorted(set(ALLOWLIST) - {(h[0], h[2]) for h in hits})
        self.assertEqual(stale, [], "ALLOWLIST entries that no longer match: remove them")


if __name__ == "__main__":
    unittest.main()
