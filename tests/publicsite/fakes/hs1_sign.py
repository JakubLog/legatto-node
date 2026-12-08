"""Test-only HS1 signing (LGF2 SPEC §2): Ed25519 ‖ ML-DSA-65 over the same message.

The office server never signs with HS1 (the Worker does, in Cloudflare), so the
host tools carry only the public half (legatto_publicsite.hs1). The fakes and
the gate tests still need fresh envelopes with the current time in the header,
so this module adds ML-DSA-65 signing (FIPS 204 algorithms 2 and 7) on top of
the verifier's primitives in legatto_pq. Deterministic variant (rnd = 0^32), as
in the LGF2 vectors: test_gate checks that it reproduces their signatures byte
for byte and that legatto_pq.verify accepts them. Never installed on a server.
"""

from __future__ import annotations

import hashlib

from legatto_publicsite import ed25519, hs1  # hs1 puts legatto_pq on sys.path

import legatto_pq as pq  # noqa: E402,I001

Q, N, K, L, D = pq.Q, pq.N, pq.K, pq.L, pq.D
GAMMA1, GAMMA2, BETA, OMEGA = pq.GAMMA1, pq.GAMMA2, pq.BETA, pq.OMEGA


def _centered(x: int, m: int) -> int:
    """x mod+- m: the representative in (-m/2, m/2]."""
    r = x % m
    return r - m if r > m // 2 else r


def _decompose(r: int) -> tuple[int, int]:
    """Decompose (alg. 36) for gamma2 = (q - 1) / 32."""
    r = r % Q
    r0 = _centered(r, 2 * GAMMA2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _power2round(r: int) -> tuple[int, int]:
    r = r % Q
    r0 = _centered(r, 1 << D)
    return (r - r0) >> D, r0


def _mul_ntt(a: list, b: list) -> list:
    return [a[i] * b[i] % Q for i in range(N)]


def _matrix_times(a: tuple, vec_hat: list) -> list:
    """A * v with A and v in the NTT domain; result back in the normal domain (mod q)."""
    out = []
    for r in range(K):
        acc = [0] * N
        for s in range(L):
            a_rs, v = a[r][s], vec_hat[s]
            acc = [acc[i] + a_rs[i] * v[i] for i in range(N)]
        out.append(pq._ntt_inverse([x % Q for x in acc]))
    return out


class _Key:
    def __init__(self, seed: bytes) -> None:
        h = hashlib.shake_256(seed + bytes((K, L))).digest(128)
        rho, rho_prime, self.key = h[:32], h[32:96], h[96:128]
        self.a = pq._expand_a(rho)
        s1 = [pq._rej_bounded_poly(rho_prime + r.to_bytes(2, "little")) for r in range(L)]
        s2 = [pq._rej_bounded_poly(rho_prime + (r + L).to_bytes(2, "little")) for r in range(K)]
        self.s1_hat = [pq._ntt([x % Q for x in p]) for p in s1]
        self.s2_hat = [pq._ntt([x % Q for x in p]) for p in s2]
        t = _matrix_times(self.a, self.s1_hat)
        t0 = [[_power2round(t[r][i] + s2[r][i])[1] for i in range(N)] for r in range(K)]
        self.t0_hat = [pq._ntt([x % Q for x in p]) for p in t0]
        self.pk = pq.public_key(seed)
        self.tr = hashlib.shake_256(self.pk).digest(64)


def _pack_z(poly: list) -> bytes:
    out = bytearray()
    for i in range(0, N, 2):
        v = (GAMMA1 - poly[i]) | ((GAMMA1 - poly[i + 1]) << 20)
        out += v.to_bytes(5, "little")
    return bytes(out)


def mldsa_sign(seed: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    """ML-DSA.Sign (alg. 2) with rnd = 0^32 (deterministic), pure ML-DSA-65."""
    key = _Key(seed)
    message = b"\x00" + bytes((len(ctx),)) + ctx + msg
    mu = hashlib.shake_256(key.tr + message).digest(64)
    rho_pp = hashlib.shake_256(key.key + bytes(32) + mu).digest(64)
    kappa = 0
    while True:
        y = [pq._unpack_z(hashlib.shake_256(rho_pp + (kappa + r).to_bytes(2, "little")).digest(pq.Z_POLY_BYTES))
             for r in range(L)]
        kappa += L
        w = _matrix_times(key.a, [pq._ntt([x % Q for x in p]) for p in y])
        w1 = [[_decompose(x)[0] for x in p] for p in w]
        w1_encoded = b"".join(bytes(p[i] | (p[i + 1] << 4) for i in range(0, N, 2)) for p in w1)
        ctilde = hashlib.shake_256(mu + w1_encoded).digest(pq.CTILDE_BYTES)
        c_hat = pq._ntt([x % Q for x in pq._sample_in_ball(ctilde)])
        cs1 = [pq._ntt_inverse(_mul_ntt(c_hat, p)) for p in key.s1_hat]
        cs2 = [pq._ntt_inverse(_mul_ntt(c_hat, p)) for p in key.s2_hat]
        z = [[_centered(y[s][i] + cs1[s][i], Q) for i in range(N)] for s in range(L)]
        r0 = [[_decompose(w[r][i] - cs2[r][i])[1] for i in range(N)] for r in range(K)]
        if max(abs(x) for p in z for x in p) >= GAMMA1 - BETA or max(abs(x) for p in r0 for x in p) >= GAMMA2 - BETA:
            continue
        ct0 = [[_centered(x, Q) for x in pq._ntt_inverse(_mul_ntt(c_hat, p))] for p in key.t0_hat]
        # MakeHint(-ct0, w - cs2 + ct0): does adding -ct0 change the high bits?
        hints = [[i for i in range(N)
                  if _decompose(w[r][i] - cs2[r][i] + ct0[r][i])[0] != _decompose(w[r][i] - cs2[r][i])[0]]
                 for r in range(K)]
        if max(abs(x) for p in ct0 for x in p) >= GAMMA2 or sum(len(h) for h in hints) > OMEGA:
            continue
        packed_hints = bytearray(OMEGA + K)
        index = 0
        for r, positions in enumerate(hints):
            for i in positions:
                packed_hints[index] = i
                index += 1
            packed_hints[OMEGA + r] = index
        return ctilde + b"".join(_pack_z(p) for p in z) + bytes(packed_hints)


def public_key(secret: bytes) -> bytes:
    return hs1.public_key(secret)


def sign(secret: bytes, msg: bytes) -> bytes:
    """HS1 signature of the 64-byte HS1 secret (ed_seed ‖ mldsa_seed): 3373 bytes."""
    assert len(secret) == hs1.SECRET_SIZE
    return ed25519.sign(secret[:32], msg) + mldsa_sign(secret[32:], msg)
