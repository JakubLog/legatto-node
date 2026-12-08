"""tests/pq: sbin/legatto_pq.py (ML-DSA-65 public_key + verify, CONTRACT §4.7).

  * NIST ACVP-Server vectors (ML-DSA keyGen and sigVer, FIPS 204; parameter set
    ML-DSA-65, pure external interface with context, internal interface, external mu);
  * interop: keys and signatures from OpenSSL (`pkeyutl`, the release signer)
    and from @noble/post-quantum (Worker, app);
  * negatives: every signature byte changed, wrong context, wrong lengths,
    signature of another key, non-canonical hint encodings, bad argument types;
  * verification and key derivation each finish in < 1 s.
"""

from __future__ import annotations

import json
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("REPO", os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "sbin"))
import legatto_pq as pq  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
HINT_OFFSET = pq.CTILDE_BYTES + pq.L * pq.Z_POLY_BYTES        # start of the hint section in a signature
TIME_LIMIT_SECONDS = 1.0


def load(name: str) -> dict:
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


def h(value: str) -> bytes:
    return bytes.fromhex(value)


ACVP = load("acvp-ml-dsa-65.json")
INTEROP = load("interop.json")
OPENSSL_CASE = next(c for c in INTEROP["cases"]
                    if c["source"].startswith("OpenSSL") and c["ctx"] == b"legatto-release".hex())
NOBLE_CASE = next(c for c in INTEROP["cases"]
                  if c["source"].startswith("@noble") and c["ctx"] == b"legatto-release".hex())


def case_bytes(case: dict) -> tuple:
    return h(case["pk"]), h(case["msg"]), h(case["sig"]), h(case["ctx"])


class Parameters(unittest.TestCase):
    def test_sizes(self) -> None:
        self.assertEqual((pq.SEED_BYTES, pq.PUBLIC_KEY_BYTES, pq.SIGNATURE_BYTES, pq.MAX_CONTEXT_BYTES),
                         (32, 1952, 3309, 255))


class Acvp(unittest.TestCase):
    def test_vector_set_complete(self) -> None:
        kinds = [c["interface"] for c in ACVP["sigver"]]
        self.assertEqual((len(ACVP["keygen"]), kinds.count("external"), kinds.count("internal"),
                          kinds.count("internal-mu")), (25, 15, 15, 15))
        self.assertTrue(any(c["testPassed"] for c in ACVP["sigver"]))
        self.assertTrue(any(not c["testPassed"] for c in ACVP["sigver"]))
        self.assertIn("", [c["context"] for c in ACVP["sigver"] if c["interface"] == "external"])

    def test_keygen(self) -> None:
        for case in ACVP["keygen"]:
            with self.subTest(tcId=case["tcId"]):
                self.assertEqual(pq.public_key(h(case["seed"])), h(case["pk"]))

    def test_sigver(self) -> None:
        for case in ACVP["sigver"]:
            pk, sig = h(case["pk"]), h(case["signature"])
            with self.subTest(tcId=case["tcId"], interface=case["interface"], reason=case["reason"]):
                if case["interface"] == "external":
                    got = pq.verify(pk, h(case["message"]), sig, h(case["context"]))
                elif case["interface"] == "internal":
                    got = pq._verify_internal(pk, h(case["message"]), sig)
                else:
                    got = pq._verify_mu(pk, h(case["mu"]), sig)
                self.assertIs(got, case["testPassed"])


class Interop(unittest.TestCase):
    def test_sources_present(self) -> None:
        sources = {c["source"].split()[0] for c in INTEROP["cases"]}
        self.assertEqual(sources, {"OpenSSL", "@noble/post-quantum"})
        self.assertIn(255, {len(h(c["ctx"])) for c in INTEROP["cases"]})
        self.assertIn(0, {len(h(c["msg"])) for c in INTEROP["cases"]})

    def test_public_key_from_seed(self) -> None:
        for case in INTEROP["cases"]:
            with self.subTest(source=case["source"], label=case["label"]):
                self.assertEqual(pq.public_key(h(case["seed"])), h(case["pk"]))

    def test_signatures_verify(self) -> None:
        for case in INTEROP["cases"]:
            pk, msg, sig, ctx = case_bytes(case)
            with self.subTest(source=case["source"], label=case["label"]):
                self.assertIs(pq.verify(pk, msg, sig, ctx), True)
                self.assertIs(pq.verify(bytearray(pk), bytearray(msg), bytearray(sig), bytearray(ctx)), True)

    def test_default_context_is_empty(self) -> None:
        case = next(c for c in INTEROP["cases"] if c["source"].startswith("OpenSSL") and not c["ctx"])
        pk, msg, sig, _ = case_bytes(case)
        self.assertIs(pq.verify(pk, msg, sig), True)


class Negatives(unittest.TestCase):
    def test_every_signature_byte(self) -> None:
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        for i in range(len(sig)):
            bad = bytearray(sig)
            bad[i] ^= 1 << (i % 8)
            with self.subTest(byte=i):
                self.assertIs(pq.verify(pk, msg, bytes(bad), ctx), False)

    def test_every_message_and_context_change(self) -> None:
        pk, msg, sig, ctx = case_bytes(NOBLE_CASE)
        for i in range(len(msg)):
            bad = bytearray(msg)
            bad[i] ^= 0x01
            with self.subTest(msg_byte=i):
                self.assertIs(pq.verify(pk, bytes(bad), sig, ctx), False)
        for other in (b"", b"legatto-promote", b"legatto-index", b"legatto-revoke", b"legatto-canary",
                      ctx + b"\x00", ctx[:-1]):
            with self.subTest(ctx=other):
                self.assertIs(pq.verify(pk, msg, sig, other), False)
        self.assertIs(pq.verify(pk, msg + b"\x00", sig, ctx), False)
        self.assertIs(pq.verify(pk, msg[:-1], sig, ctx), False)

    def test_context_is_not_message_prefix(self) -> None:
        # pure ML-DSA binds len(ctx): moving bytes between context and message must fail
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        self.assertIs(pq.verify(pk, ctx[-1:] + msg, sig, ctx[:-1]), False)
        self.assertIs(pq.verify(pk, ctx + msg, sig, b""), False)

    def test_context_longer_than_255(self) -> None:
        pk, msg, sig, _ = case_bytes(OPENSSL_CASE)
        self.assertIs(pq.verify(pk, msg, sig, bytes(256)), False)

    def test_wrong_lengths(self) -> None:
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        for bad_sig in (b"", sig[:-1], sig + b"\x00", sig[:pq.CTILDE_BYTES], sig + sig):
            with self.subTest(sig_len=len(bad_sig)):
                self.assertIs(pq.verify(pk, msg, bad_sig, ctx), False)
        for bad_pk in (b"", pk[:-1], pk + b"\x00", pk[:32]):
            with self.subTest(pk_len=len(bad_pk)):
                self.assertIs(pq.verify(bad_pk, msg, sig, ctx), False)

    def test_signature_of_another_key(self) -> None:
        o_pk, o_msg, o_sig, o_ctx = case_bytes(OPENSSL_CASE)
        n_pk, n_msg, n_sig, n_ctx = case_bytes(NOBLE_CASE)
        self.assertEqual((o_msg, o_ctx), (n_msg, n_ctx))
        self.assertIs(pq.verify(n_pk, o_msg, o_sig, o_ctx), False)
        self.assertIs(pq.verify(o_pk, n_msg, n_sig, n_ctx), False)

    def test_public_key_bit_flips(self) -> None:
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        for i in (0, 31, 32, 33, 1000, len(pk) - 1):          # rho and t1
            bad = bytearray(pk)
            bad[i] ^= 0x10
            with self.subTest(pk_byte=i):
                self.assertIs(pq.verify(bytes(bad), msg, sig, ctx), False)

    def test_non_canonical_hint(self) -> None:
        # The same hint set in another encoding must not verify (strong unforgeability,
        # FIPS 204 alg. 21): reordered positions, non-zero padding, overlapping counts.
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        y = bytearray(sig[HINT_OFFSET:])
        counts = list(y[pq.OMEGA:])
        total = counts[-1]
        self.assertLess(total, pq.OMEGA, "fixture signature needs free hint slots")
        starts = [0] + counts[:-1]
        row = next(r for r in range(pq.K) if counts[r] - starts[r] >= 2)

        swapped = bytearray(y)
        a = starts[row]
        swapped[a], swapped[a + 1] = swapped[a + 1], swapped[a]
        duplicated = bytearray(y)
        duplicated[a + 1] = duplicated[a]
        padded = bytearray(y)
        padded[total] = 1
        padded_last = bytearray(y)
        padded_last[pq.OMEGA - 1] = 0xFF
        decreasing = bytearray(y)
        decreasing[pq.OMEGA + row] = starts[row] - 1 if starts[row] else 0xFF
        too_many = bytearray(y)
        too_many[pq.OMEGA + pq.K - 1] = pq.OMEGA + 1
        for label, hint in (("swapped", swapped), ("duplicated", duplicated), ("padding", padded),
                            ("padding last", padded_last), ("count decreasing", decreasing),
                            ("count > omega", too_many)):
            with self.subTest(hint=label):
                self.assertIsNone(pq._unpack_hint(bytes(hint)))
                self.assertIs(pq.verify(pk, msg, sig[:HINT_OFFSET] + bytes(hint), ctx), False)
        self.assertIsNotNone(pq._unpack_hint(bytes(y)))

    def test_z_norm_bound(self) -> None:
        # A z coefficient of gamma1 - beta (the first value outside the bound) is rejected
        # before anything else; gamma1 - beta - 1 passes the norm check (then fails c~).
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        mu = b"\x00" * 64
        for value, rejected_by_norm in ((pq.GAMMA1 - pq.BETA, True), (-(pq.GAMMA1 - pq.BETA), True),
                                        (pq.GAMMA1 - pq.BETA - 1, False), (-(pq.GAMMA1 - pq.BETA - 1), False)):
            packed = (pq.GAMMA1 - value).to_bytes(5, "little")       # coefficient 0 of z[0], low 20 bits
            first = bytearray(sig[pq.CTILDE_BYTES:pq.CTILDE_BYTES + 5])
            word = int.from_bytes(first, "little") & ~0xFFFFF | int.from_bytes(packed, "little")
            bad = sig[:pq.CTILDE_BYTES] + word.to_bytes(5, "little") + sig[pq.CTILDE_BYTES + 5:]
            self.assertEqual(pq._unpack_z(bad[pq.CTILDE_BYTES:pq.CTILDE_BYTES + pq.Z_POLY_BYTES])[0], value)
            with self.subTest(value=value):
                calls = []
                original = pq._expand_a
                pq._expand_a = lambda rho: calls.append(rho) or original(rho)
                try:
                    self.assertIs(pq._verify_mu(pk, mu, bad), False)
                finally:
                    pq._expand_a = original
                self.assertEqual(calls == [], rejected_by_norm)
        self.assertIs(pq.verify(pk, msg, sig, ctx), True)

    def test_bad_types_never_raise(self) -> None:
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        for args in ((None, msg, sig, ctx), (pk, "text", sig, ctx), (pk, msg, sig.hex(), ctx),
                     (pk, msg, sig, "legatto-release"), (1, 2, 3, 4)):
            with self.subTest(types=[type(a).__name__ for a in args]):
                self.assertIs(pq.verify(*args), False)
        for args in ((pk, msg), (pk,)):
            with self.assertRaises(TypeError):
                pq.verify(*args)

    def test_public_key_rejects_bad_seed(self) -> None:
        for seed in (b"", bytes(31), bytes(33), "0" * 32, None):
            with self.subTest(seed=seed):
                with self.assertRaises(ValueError):
                    pq.public_key(seed)


class Boundaries(unittest.TestCase):
    """Hand-derived values of the FIPS 204 helpers at their edges (signatures hit them rarely)."""

    def test_hint_decoding(self) -> None:
        omega, k = pq.OMEGA, pq.K
        canonical = bytes([1, 2, 3, 7]) + bytes(omega - 4) + bytes([3, 3, 4, 4, 4, 4])
        self.assertEqual(pq._unpack_hint(canonical), [[1, 2, 3], [], [7], [], [], []])
        full = bytes(range(omega)) + bytes([omega] * k)              # all omega hints in row 0
        self.assertEqual(pq._unpack_hint(full), [list(range(omega))] + [[]] * (k - 1))
        bad = {
            "count above omega": bytes(range(omega)) + bytes([omega] * (k - 1) + [omega + 1]),
            "count below previous": bytes([1, 2, 3]) + bytes(omega - 3) + bytes([3, 2, 3, 3, 3, 3]),
            "positions not increasing": bytes([3, 2]) + bytes(omega - 2) + bytes([2] * k),
            "position repeated in a row": bytes([5, 5]) + bytes(omega - 2) + bytes([2] * k),
            "padding not zero": bytes([1, 2, 3, 0, 9]) + bytes(omega - 5) + bytes([3] * k),
        }
        for label, y in bad.items():
            with self.subTest(label):
                self.assertEqual(len(y), omega + k)
                self.assertIsNone(pq._unpack_hint(y))
        # the same position in two different rows is allowed (rows are independent)
        self.assertEqual(pq._unpack_hint(bytes([5, 5]) + bytes(omega - 2) + bytes([1] + [2] * (k - 1))),
                         [[5], [5], [], [], [], []])

    def test_use_hint(self) -> None:
        g2 = pq.GAMMA2
        # (r, hint) -> w1; Decompose: r1 = (r - r0) / 2*gamma2 with r0 in (-gamma2, gamma2],
        # except r - r0 = q - 1 -> r1 = 0, r0 = r0 - 1; hint moves r1 by +1 when r0 > 0, else -1.
        table = [
            ((0, 0), 0), ((0, 1), 15),                  # r0 = 0 is not > 0: down, wraps mod 16
            ((1, 1), 1),
            ((g2, 0), 0), ((g2, 1), 1),                  # r0 = gamma2 stays positive
            ((g2 + 1, 0), 1), ((g2 + 1, 1), 0),          # r0 = -(gamma2 - 1)
            ((2 * g2, 0), 1), ((2 * g2, 1), 0),          # r0 = 0 again
            ((15 * 2 * g2 + g2, 1), 0),                  # r1 = 15, up wraps to 0
            ((pq.Q - 1, 0), 0), ((pq.Q - 1, 1), 15),     # special case: r1 = 0, r0 = -1
            ((pq.Q - g2, 0), 0), ((pq.Q - g2, 1), 15),   # r0 = 1 - gamma2 lands on the special case
            ((pq.Q - 1 - g2, 0), 15), ((pq.Q - 1 - g2, 1), 0),
            ((pq.Q - 2 - g2, 0), 15), ((pq.Q - 2 - g2, 1), 0),
        ]
        for (r, hint), w1 in table:
            with self.subTest(r=r, hint=hint):
                self.assertEqual(pq._use_hint(hint, r), w1)

    def test_power2round(self) -> None:
        half = 1 << (pq.D - 1)
        for r, r1 in ((0, 0), (half, 0), (half + 1, 1), (3 * half, 1), (3 * half + 1, 2), (pq.Q - 1, 1023)):
            with self.subTest(r=r):
                self.assertEqual(pq._power2round_high(r), r1)



class Timing(unittest.TestCase):
    def test_verify_and_public_key_under_one_second(self) -> None:
        pk, msg, sig, ctx = case_bytes(OPENSSL_CASE)
        seed = h(OPENSSL_CASE["seed"])
        pq._expand_a.cache_clear()                               # cold: ExpandA included
        start = time.perf_counter()
        self.assertIs(pq.verify(pk, msg, sig, ctx), True)
        verify_s = time.perf_counter() - start
        pq._expand_a.cache_clear()
        start = time.perf_counter()
        self.assertEqual(pq.public_key(seed), pk)
        keygen_s = time.perf_counter() - start
        print("\n  python %s: verify %.1f ms, public_key %.1f ms" % (
            sys.version.split()[0], verify_s * 1000, keygen_s * 1000), file=sys.stderr)
        self.assertLess(verify_s, TIME_LIMIT_SECONDS)
        self.assertLess(keygen_s, TIME_LIMIT_SECONDS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
