"""ML-DSA-65 (FIPS 204) public keys and signature verification, Python stdlib only.

Used on the office server, where the system OpenSSL (3.0 on Ubuntu 24.04) has
no ML-DSA:
  * the updater checks the post-quantum signature (`<document>.<signer>.pqsig`)
    that every release document carries next to its sshsig (CONTRACT §4.7);
  * the public-site gate checks the ML-DSA half of the HS1 hybrid signature of
    the Worker and derives the HS1 public key from its seed.

API (stable, CONTRACT §4.7):
  public_key(seed)                 32-byte seed (FIPS 204 xi) -> 1952-byte public key
  verify(pk, msg, sig, ctx=b"")    pure ML-DSA-65 (external interface, no
                                   pre-hash); returns bool and never raises

The code follows FIPS 204 (August 2024) algorithm by algorithm; the function
comments name the algorithm numbers. Timing is not constant: verification
touches only public data, and public_key() is used for keys generated on the
same host, never for a secret under attacker influence.

Installed by the base role to /opt/legatto/lib/pq/legatto_pq.py (contract:
legatto_paths.lib_pq); tools add that directory to sys.path. Python >= 3.9.
"""

from __future__ import annotations

import functools
import hashlib
import hmac

__all__ = ["public_key", "verify", "SEED_BYTES", "PUBLIC_KEY_BYTES", "SIGNATURE_BYTES", "MAX_CONTEXT_BYTES"]

# --- ML-DSA-65 parameters (FIPS 204 table 1) -----------------------------------
Q = 8380417
N = 256
D = 13
K = 6
L = 5
ETA = 4
TAU = 49
LAMBDA = 192
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = TAU * ETA
OMEGA = 55

SEED_BYTES = 32
CTILDE_BYTES = LAMBDA // 4                                   # 48
T1_POLY_BYTES = N * 10 // 8                                  # 320: t1 coefficients are 10 bits
Z_POLY_BYTES = N * 20 // 8                                   # 640: z coefficients are 20 bits
PUBLIC_KEY_BYTES = 32 + K * T1_POLY_BYTES                    # 1952
SIGNATURE_BYTES = CTILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K  # 3309
MAX_CONTEXT_BYTES = 255

_W1_MAX = (Q - 1) // (2 * GAMMA2)                            # 16 high-bit values, 4 bits each


def _bitrev8(x: int) -> int:
    return int("{:08b}".format(x)[::-1], 2)


# zetas[i] = 1753^BitRev8(i) mod q (FIPS 204 appendix B); 256^-1 mod q for NTT^-1.
_ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(N)]
_N_INV = pow(N, Q - 2, Q)


# --- NTT (algorithms 41, 42) -----------------------------------------------------
def _ntt(a: list) -> list:
    w = list(a)
    m = 0
    length = 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length >>= 1
    return w


def _ntt_inverse(a: list) -> list:
    w = list(a)
    m = N
    length = 1
    while length < N:
        for start in range(0, N, 2 * length):
            m -= 1
            z = Q - _ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                u = w[j + length]
                w[j] = (t + u) % Q
                w[j + length] = z * (t - u) % Q
        length <<= 1
    return [x * _N_INV % Q for x in w]


# --- Sampling (algorithms 29, 30, 31, 32, 33) ---------------------------------------
# hashlib has no incremental squeeze: a longer digest of the same input extends
# the shorter one, so a sampler that runs out of bytes squeezes again with twice
# the length and restarts (same result as reading further from the stream).

def _rej_ntt_poly(seed: bytes) -> list:
    """RejNTTPoly (alg. 30) with CoeffFromThreeBytes (alg. 14)."""
    n = 840                                                  # 5 SHAKE128 blocks; always a multiple of 3
    while True:
        buf = hashlib.shake_128(seed).digest(n)
        out = []
        for i in range(0, n, 3):
            v = buf[i] | (buf[i + 1] << 8) | ((buf[i + 2] & 0x7F) << 16)
            if v < Q:
                out.append(v)
                if len(out) == N:
                    return out
        n *= 2


def _rej_bounded_poly(seed: bytes) -> list:
    """RejBoundedPoly (alg. 31) with CoeffFromHalfByte (alg. 15) for eta = 4."""
    n = 272                                                  # 2 SHAKE256 blocks
    while True:
        buf = hashlib.shake_256(seed).digest(n)
        out = []
        for b in buf:
            z0 = b & 0x0F
            z1 = b >> 4
            if z0 < 9:
                out.append(ETA - z0)
            if z1 < 9 and len(out) < N:
                out.append(ETA - z1)
            if len(out) == N:
                return out
        n *= 2


def _sample_in_ball(ctilde: bytes) -> list:
    """SampleInBall (alg. 29): tau coefficients +-1, the rest 0."""
    n = 272
    while True:
        buf = hashlib.shake_256(ctilde).digest(n)
        signs = int.from_bytes(buf[:8], "little")
        c = [0] * N
        pos = 8
        for i in range(N - TAU, N):
            while pos < n and buf[pos] > i:
                pos += 1
            if pos >= n:
                break
            j = buf[pos]
            pos += 1
            c[i] = c[j]
            c[j] = 1 - 2 * (signs & 1)
            signs >>= 1
        else:
            return c
        n *= 2


@functools.lru_cache(maxsize=8)
def _expand_a(rho: bytes) -> tuple:
    """ExpandA (alg. 32): the k x l matrix A in the NTT domain."""
    return tuple(tuple(_rej_ntt_poly(rho + bytes((s, r))) for s in range(L)) for r in range(K))


# --- Encodings (algorithms 16-22, 28) --------------------------------------------
def _unpack_t1(b: bytes) -> list:
    out = []
    for i in range(0, T1_POLY_BYTES, 5):
        v = int.from_bytes(b[i:i + 5], "little")
        out.extend((v & 0x3FF, (v >> 10) & 0x3FF, (v >> 20) & 0x3FF, v >> 30))
    return out


def _unpack_z(b: bytes) -> list:
    """BitUnpack(b, gamma1 - 1, gamma1): coefficients in [-(gamma1 - 1), gamma1]."""
    out = []
    for i in range(0, Z_POLY_BYTES, 5):
        v = int.from_bytes(b[i:i + 5], "little")
        out.append(GAMMA1 - (v & 0xFFFFF))
        out.append(GAMMA1 - (v >> 20))
    return out


def _unpack_hint(y: bytes):
    """HintBitUnpack (alg. 21): k lists of hint positions, None when malformed."""
    hints = []
    index = 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        first = index
        positions = []
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            positions.append(y[index])
            index += 1
        hints.append(positions)
    for i in range(index, OMEGA):
        if y[i] != 0:
            return None
    return hints


# --- Rounding (algorithms 35, 36, 40) ---------------------------------------------
def _power2round_high(r: int) -> int:
    r0 = r & ((1 << D) - 1)
    if r0 > 1 << (D - 1):
        r0 -= 1 << D
    return (r - r0) >> D


def _use_hint(hint: int, r: int) -> int:
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (r - r0) // (2 * GAMMA2)
    if not hint:
        return r1
    return (r1 + 1) % _W1_MAX if r0 > 0 else (r1 - 1) % _W1_MAX


# --- Public API ---------------------------------------------------------------------
def public_key(seed: bytes) -> bytes:
    """ML-DSA.KeyGen_internal (alg. 6), public half: seed xi -> pk (1952 bytes).

    Raises ValueError for a seed that is not 32 bytes.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_BYTES:
        raise ValueError("ML-DSA-65 seed must be %d bytes" % SEED_BYTES)
    h = hashlib.shake_256(bytes(seed) + bytes((K, L))).digest(128)
    rho, rho_prime = h[:32], h[32:96]
    a = _expand_a(rho)
    s1_hat = [_ntt([x % Q for x in _rej_bounded_poly(rho_prime + r.to_bytes(2, "little"))]) for r in range(L)]
    out = bytearray(rho)
    for r in range(K):
        acc = [0] * N
        for s in range(L):
            a_rs = a[r][s]
            s1 = s1_hat[s]
            acc = [acc[i] + a_rs[i] * s1[i] for i in range(N)]
        t = _ntt_inverse([x % Q for x in acc])
        s2 = _rej_bounded_poly(rho_prime + (r + L).to_bytes(2, "little"))
        t1 = [_power2round_high((t[i] + s2[i]) % Q) for i in range(N)]
        for i in range(0, N, 4):
            v = t1[i] | (t1[i + 1] << 10) | (t1[i + 2] << 20) | (t1[i + 3] << 30)
            out += v.to_bytes(5, "little")
    return bytes(out)


def _verify_mu(pk: bytes, mu: bytes, sig: bytes) -> bool:
    """Lines 1-4 and 7-13 of ML-DSA.Verify_internal (alg. 8) for a given mu."""
    if len(pk) != PUBLIC_KEY_BYTES or len(sig) != SIGNATURE_BYTES:
        return False
    ctilde = sig[:CTILDE_BYTES]
    off = CTILDE_BYTES
    z = []
    bound = GAMMA1 - BETA
    for _ in range(L):
        poly = _unpack_z(sig[off:off + Z_POLY_BYTES])
        off += Z_POLY_BYTES
        if any(x >= bound or x <= -bound for x in poly):
            return False
        z.append(poly)
    hints = _unpack_hint(sig[off:])
    if hints is None:
        return False

    a = _expand_a(pk[:32])
    z_hat = [_ntt([x % Q for x in poly]) for poly in z]
    c_hat = _ntt([x % Q for x in _sample_in_ball(ctilde)])
    w1_encoded = bytearray()
    for r in range(K):
        acc = [0] * N
        for s in range(L):
            a_rs = a[r][s]
            zs = z_hat[s]
            acc = [acc[i] + a_rs[i] * zs[i] for i in range(N)]
        off = 32 + r * T1_POLY_BYTES
        t1_hat = _ntt([x << D for x in _unpack_t1(pk[off:off + T1_POLY_BYTES])])
        w_approx = _ntt_inverse([(acc[i] - c_hat[i] * t1_hat[i]) % Q for i in range(N)])
        hint = [0] * N
        for i in hints[r]:
            hint[i] = 1
        w1 = [_use_hint(hint[i], w_approx[i]) for i in range(N)]
        w1_encoded += bytes(w1[i] | (w1[i + 1] << 4) for i in range(0, N, 2))
    expected = hashlib.shake_256(mu + bytes(w1_encoded)).digest(CTILDE_BYTES)
    return hmac.compare_digest(ctilde, expected)


def _verify_internal(pk: bytes, message: bytes, sig: bytes) -> bool:
    """ML-DSA.Verify_internal (alg. 8): message = M' (already domain-separated)."""
    if len(pk) != PUBLIC_KEY_BYTES:
        return False
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + message).digest(64)
    return _verify_mu(pk, mu, sig)


def verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """ML-DSA.Verify (alg. 3), pure ML-DSA-65 with context string ctx (<= 255 bytes).

    Returns True only for a valid signature; any malformed input gives False.
    """
    try:
        if not all(isinstance(x, (bytes, bytearray)) for x in (pk, msg, sig, ctx)):
            return False
        if len(ctx) > MAX_CONTEXT_BYTES:
            return False
        message = b"\x00" + bytes((len(ctx),)) + bytes(ctx) + bytes(msg)
        return _verify_internal(bytes(pk), message, bytes(sig))
    except Exception:  # noqa: BLE001 - the contract is "never raises"
        return False
