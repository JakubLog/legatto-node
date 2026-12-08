"""Test-only ML-DSA-65 signer (FIPS 204 KeyGen_internal + Sign_internal, deterministic).

The updater tests sign release documents on the test machine and inside the
Ubuntu 24.04 image, whose OpenSSL 3.0 has no ML-DSA; the vendor signs with
`openssl pkeyutl` (release/lib/relcore.py). This module reuses the sampling,
NTT and encodings of sbin/legatto_pq.py and adds the secret-key half. It is
NOT constant time and never used outside tests. Every signature it makes is
checked by the tests with the real verifier (legatto_pq.verify), which is
validated against NIST ACVP, OpenSSL and @noble/post-quantum (tests/pq).
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "sbin"))
import legatto_pq as pq  # noqa: E402

Q, N, K, L, D = pq.Q, pq.N, pq.K, pq.L, pq.D
GAMMA1, GAMMA2, BETA, OMEGA = pq.GAMMA1, pq.GAMMA2, pq.BETA, pq.OMEGA


def _mod_pm(r: int, alpha: int) -> int:
    """r mod+- alpha: the representative in (-alpha/2, alpha/2]."""
    r0 = r % alpha
    if r0 > alpha // 2:
        r0 -= alpha
    return r0


def _decompose(r: int):
    """Decompose (alg. 36): (r1, r0)."""
    r = r % Q
    r0 = _mod_pm(r, 2 * GAMMA2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _norm(poly) -> int:
    return max(abs(_mod_pm(x, Q)) for x in poly)


def _mul(a_hat, b_hat):
    return [a_hat[i] * b_hat[i] % Q for i in range(N)]


class SigningKey:
    """ML-DSA-65 key from a 32-byte seed (FIPS 204 xi)."""

    def __init__(self, seed: bytes):
        if len(seed) != pq.SEED_BYTES:
            raise ValueError("seed must be 32 bytes")
        h = hashlib.shake_256(seed + bytes((K, L))).digest(128)
        self.rho, rho_prime, self.key = h[:32], h[32:96], h[96:]
        s1 = [pq._rej_bounded_poly(rho_prime + r.to_bytes(2, "little")) for r in range(L)]
        s2 = [pq._rej_bounded_poly(rho_prime + (r + L).to_bytes(2, "little")) for r in range(K)]
        self.a_hat = pq._expand_a(self.rho)
        self.s1_hat = [pq._ntt([x % Q for x in p]) for p in s1]
        self.s2_hat = [pq._ntt([x % Q for x in p]) for p in s2]
        t0 = []
        for r in range(K):
            acc = [0] * N
            for s in range(L):
                acc = [acc[i] + self.a_hat[r][s][i] * self.s1_hat[s][i] for i in range(N)]
            t = pq._ntt_inverse([x % Q for x in acc])
            t0.append([_mod_pm((t[i] + s2[r][i]) % Q, 1 << D) for i in range(N)])
        self.t0_hat = [pq._ntt([x % Q for x in p]) for p in t0]
        self.public = pq.public_key(seed)
        self.tr = hashlib.shake_256(self.public).digest(64)

    def sign(self, msg: bytes, ctx: bytes = b"") -> bytes:
        """Pure ML-DSA-65 (alg. 2 with rnd = 0^32, the deterministic variant)."""
        if len(ctx) > pq.MAX_CONTEXT_BYTES:
            raise ValueError("context too long")
        mu = hashlib.shake_256(self.tr + b"\x00" + bytes((len(ctx),)) + ctx + msg).digest(64)
        rho2 = hashlib.shake_256(self.key + bytes(32) + mu).digest(64)
        kappa = 0
        while True:
            y = []
            for r in range(L):
                v = hashlib.shake_256(rho2 + (kappa + r).to_bytes(2, "little")).digest(pq.Z_POLY_BYTES)
                y.append(pq._unpack_z(v))
            kappa += L
            y_hat = [pq._ntt([x % Q for x in p]) for p in y]
            w = []
            for r in range(K):
                acc = [0] * N
                for s in range(L):
                    acc = [acc[i] + self.a_hat[r][s][i] * y_hat[s][i] for i in range(N)]
                w.append(pq._ntt_inverse([x % Q for x in acc]))
            w1 = [[_decompose(x)[0] for x in p] for p in w]
            w1_enc = b"".join(bytes(p[i] | (p[i + 1] << 4) for i in range(0, N, 2)) for p in w1)
            ctilde = hashlib.shake_256(mu + w1_enc).digest(pq.CTILDE_BYTES)
            c_hat = pq._ntt([x % Q for x in pq._sample_in_ball(ctilde)])
            cs1 = [pq._ntt_inverse(_mul(c_hat, self.s1_hat[s])) for s in range(L)]
            z = [[(y[s][i] + cs1[s][i]) % Q for i in range(N)] for s in range(L)]
            cs2 = [pq._ntt_inverse(_mul(c_hat, self.s2_hat[r])) for r in range(K)]
            w_cs2 = [[(w[r][i] - cs2[r][i]) % Q for i in range(N)] for r in range(K)]
            if max(_norm(p) for p in z) >= GAMMA1 - BETA:
                continue
            if max(abs(_decompose(x)[1]) for p in w_cs2 for x in p) >= GAMMA2 - BETA:
                continue
            ct0 = [pq._ntt_inverse(_mul(c_hat, self.t0_hat[r])) for r in range(K)]
            if max(_norm(p) for p in ct0) >= GAMMA2:
                continue
            # MakeHint(-ct0, w - cs2 + ct0): HighBits(w - cs2 + ct0) != HighBits(w - cs2).
            hints = [[i for i in range(N)
                      if _decompose(w_cs2[r][i] + ct0[r][i])[0] != _decompose(w_cs2[r][i])[0]]
                     for r in range(K)]
            if sum(len(h) for h in hints) > OMEGA:
                continue
            out = bytearray(ctilde)
            for p in z:
                for i in range(0, N, 2):
                    v = (GAMMA1 - _mod_pm(p[i], Q)) | ((GAMMA1 - _mod_pm(p[i + 1], Q)) << 20)
                    out += v.to_bytes(5, "little")
            packed = bytearray(OMEGA + K)
            index = 0
            for r, h in enumerate(hints):
                for pos in h:
                    packed[index] = pos
                    index += 1
                packed[OMEGA + r] = index
            return bytes(out + packed)


def test_seed(label: str) -> bytes:
    """Deterministic seed of a named test key."""
    return hashlib.sha256(("legatto-test-pq:" + label).encode()).digest()
