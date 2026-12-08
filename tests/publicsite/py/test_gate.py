"""Host gate against the static LGF2 vectors of legatto-app (SPEC.md §7), copied
byte for byte to tests/publicsite/fixtures/lgf2-vectors.json: HS1 keys and
signatures, form key, both envelopes, every negative of the stages the gate runs
(parse, signer, signature). The vectors were made by @noble/post-quantum; the
gate verifies them with ed25519.py + legatto_pq.py."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import unittest

from fixture import REPO

import hs1_sign  # noqa: I001  (fakes/, on sys.path once fixture is imported)

from legatto_publicsite import envelope, hs1, intake

VECTORS = REPO / "tests" / "publicsite" / "fixtures" / "lgf2-vectors.json"
LGF2_VECTORS_SHA256 = "01aac656f0b859d0011f9673e411b9375d7b3958aeef5b3e4d1fc1d98012aa73"
GATE_STAGES = ("parse", "signer", "signature")
DAY_MS = 24 * 3600 * 1000


def b64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def apply_negative(body: bytes, negative: dict) -> bytes:
    if "envelope_b64" in negative:
        return b64(negative["envelope_b64"])
    out = bytearray(body)
    for patch in negative.get("patch", []):
        if "xor" in patch:
            out[patch["offset"]] ^= patch["xor"]
        else:
            data = bytes.fromhex(patch["hex"])
            out[patch["offset"]:patch["offset"] + len(data)] = data
    if "truncate" in negative:
        del out[negative["truncate"]:]
    out += bytes(negative.get("append", 0))
    return bytes(out)


class GateVectorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw = VECTORS.read_bytes()
        cls.v = json.loads(cls.raw)
        keys = cls.v["keys"]
        cls.worker_pub = b64(keys["worker_hs1_public"])
        cls.signers = {bytes.fromhex(keys["worker_kid"]): cls.worker_pub}
        cls.office_kids = {bytes.fromhex(keys["office_kid"])}

    def check(self, body: bytes, received_ms: int | None = None) -> envelope.Verdict:
        now = int.from_bytes(body[22:30], "big") if received_ms is None else received_ms
        return envelope.check(body, self.office_kids, self.signers, now)

    def test_pinned_copy(self) -> None:
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), LGF2_VECTORS_SHA256)
        worker_pin = (REPO / "worker" / "test" / "tools" / "lgf2-vectors.ts").read_text()
        self.assertIn(f"LGF2_VECTORS_SHA256 = '{LGF2_VECTORS_SHA256}'", worker_pin)
        self.assertEqual(self.v["spec"], envelope.FORMAT)

    def test_sizes(self) -> None:
        sizes = self.v["sizes"]
        self.assertEqual((sizes["envelope"], sizes["header"], sizes["meta_offset"], sizes["ct_offset"]),
                         (envelope.ENVELOPE_SIZE, envelope.SIGNED_HEADER_SIZE, envelope.META_OFFSET, envelope.CT_OFFSET))
        self.assertEqual((sizes["meta_ct"], sizes["ct"], sizes["xwing_public"]),
                         (envelope.META_CT_SIZE, envelope.FORM_CT_SIZE, envelope.FORM_KEY_PUBLIC_SIZE))
        self.assertEqual((sizes["hs1_secret"], sizes["hs1_public"], sizes["hs1_sig"]),
                         (hs1.SECRET_SIZE, hs1.PUBLIC_SIZE, hs1.SIG_SIZE))

    def test_hs1_keys_derive_on_the_host(self) -> None:
        keys = self.v["keys"]
        for name in ("worker", "selftest", "other"):
            pub = hs1.public_key(b64(keys[f"{name}_hs1_secret"]))
            self.assertEqual(pub, b64(keys[f"{name}_hs1_public"]), name)
            self.assertEqual(hs1.key_id(pub).hex(), keys[f"{name}_kid"], name)

    def test_hs1_cases(self) -> None:
        message = b64(self.v["hs1"]["message"])
        labels = set()
        for case in self.v["hs1"]["cases"]:
            labels.add(case["label"])
            with self.subTest(case["label"]):
                self.assertEqual(hs1.verify(b64(case["public"]), message, b64(case["sig"])), case["ok"])
        self.assertEqual(labels, {"valid", "ed25519_only_valid", "mldsa_only_valid", "other_key"})
        self.assertFalse(hs1.verify(self.worker_pub, message, b""))
        self.assertFalse(hs1.verify(self.worker_pub[:-1], message, b64(self.v["hs1"]["cases"][0]["sig"])))

    def test_test_signer_reproduces_the_vectors(self) -> None:
        """The fakes sign with hs1_sign: it must give the vectors' deterministic signature byte for byte."""
        message = b64(self.v["hs1"]["message"])
        valid = next(c for c in self.v["hs1"]["cases"] if c["label"] == "valid")
        self.assertEqual(hs1_sign.sign(b64(self.v["keys"]["worker_hs1_secret"]), message), b64(valid["sig"]))

    def test_form_key(self) -> None:
        keys, form_key = self.v["keys"], self.v["form_key"]
        self.assertEqual(envelope.parse_form_key(form_key), b64(keys["office_public"]))
        self.assertEqual(envelope.form_key_document(b64(keys["office_public"])), form_key)
        self.assertRegex(keys["office_key_line"], r"^[0-9a-f]{16} [A-Za-z0-9+/]{43}=$")
        self.assertTrue(keys["office_key_line"].startswith(keys["office_kid"] + " "))
        for broken in ({**form_key, "v": 1}, {**form_key, "alg": "x25519"}, {**form_key, "kid": "0" * 16},
                       {**form_key, "pub": form_key["pub"][:-4]}, {"v": 1, "kid": form_key["kid"], "x25519": "AA=="}):
            self.assertIsNone(envelope.parse_form_key(broken))

    def test_envelopes_pass(self) -> None:
        for name, kind in (("submission", "submission"), ("selftest", "selftest")):
            with self.subTest(name):
                body = b64(self.v[name]["envelope_b64"])
                verdict = self.check(body)
                self.assertTrue(verdict.ok, verdict.reason)
                self.assertEqual((verdict.kind, verdict.digest), (kind, hashlib.sha256(body).hexdigest()))
                self.assertEqual(intake.form_ref(body), self.v[name]["ref"])
                received = verdict.received_at_ms
                self.assertEqual(self.check(body, received + 17 * DAY_MS).reason, "expired")
                self.assertEqual(self.check(body, received - 11 * 60 * 1000).reason, "expired")
                self.assertEqual(envelope.check(body, set(), self.signers, received).reason, "unknown_office_kid")

    def test_negatives(self) -> None:
        body = b64(self.v["submission"]["envelope_b64"])
        received = int.from_bytes(body[22:30], "big")
        stages = set()
        for negative in self.v["negatives"]:
            stages.add(negative["stage"])
            with self.subTest(negative["label"]):
                verdict = self.check(apply_negative(body, negative), received)
                if negative["stage"] in GATE_STAGES:
                    self.assertEqual(verdict.reason, negative["error"])
                else:  # open: the processor decrypts; the gate passes a correctly signed envelope
                    self.assertEqual(negative["stage"], "open")
                    self.assertTrue(verdict.ok, verdict.reason)
        self.assertEqual(stages, {"parse", "signer", "signature", "open"})

    def test_signers_d_files(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            keys = self.v["keys"]
            (d / f"{keys['worker_kid']}.pub").write_text(keys["worker_hs1_public"] + "\n")
            (d / "lgf1.pub").write_text(base64.b64encode(self.worker_pub[:32]).decode() + "\n")
            not_a_point = bytearray(self.worker_pub)
            not_a_point[0:32] = b"\xff" * 31 + b"\x7f"  # y >= p: no canonical point
            (d / "bad.pub").write_text(base64.b64encode(bytes(not_a_point)).decode())
            (d / "junk.pub").write_text("not base64!")
            self.assertEqual(envelope.load_signers(d), self.signers)

    def test_python_side_has_no_lgf1_names(self) -> None:
        sources = "".join(p.read_text() for p in (REPO / "site-publisher" / "sbin" / "legatto_publicsite").glob("*.py"))
        for old in ("legatto-form-x25519", "legatto-selftest-ed25519", "OFFICE_X25519_PUB", "SELFTEST_ED25519_PUB",
                    "x25519_public_key", '"LGF1"', 'b"LGF1"'):
            self.assertNotIn(old, sources)
        self.assertIsNone(re.search(r"legatto-forms-v1", sources))


if __name__ == "__main__":
    unittest.main()
