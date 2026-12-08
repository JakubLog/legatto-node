"""HS1 hybrid signature of LGF2 (legatto-app packages/public-submission/SPEC.md §2),
host side: key generation and verification, Python stdlib only.

  sk  = ed_seed[32] ‖ mldsa_seed[32]                                  64 bytes
  pk  = Ed25519.pub(ed_seed) ‖ ML-DSA-65.KeyGen(mldsa_seed).pk         1984 bytes
  sig = Ed25519.Sign(ed_seed, M) ‖ ML-DSA-65.Sign(sk, M, ctx="")       3373 bytes
  kid = SHA-256(pk)[0:8]

A signature is valid only when BOTH halves are valid for the same message.
Ed25519 is the strict verifier of ed25519.py; ML-DSA-65 is legatto_pq.py
(installed by the base role to legatto_paths.lib_pq, outside this package).
The server generates HS1 keys (Worker signing key, self-test key) but never
signs with them: the Worker signs envelopes, the app image signs self-tests.
"""

from __future__ import annotations

import os
import sys

from . import common, ed25519

if common.P_LIB_PQ not in sys.path:
    sys.path.append(common.P_LIB_PQ)
import legatto_pq  # noqa: E402

ED25519_PUBLIC_SIZE = 32
ED25519_SIG_SIZE = 64
SECRET_SIZE = 64
PUBLIC_SIZE = ED25519_PUBLIC_SIZE + legatto_pq.PUBLIC_KEY_BYTES  # 1984
SIG_SIZE = ED25519_SIG_SIZE + legatto_pq.SIGNATURE_BYTES  # 3373


def generate_secret() -> bytes:
    return os.urandom(SECRET_SIZE)


def public_key(secret: bytes) -> bytes:
    if len(secret) != SECRET_SIZE:
        raise ValueError("HS1 secret must be 64 bytes")
    return ed25519.public_key(secret[:32]) + legatto_pq.public_key(secret[32:])


def key_id(public: bytes) -> bytes:
    return ed25519.key_id(public)


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """True only when the Ed25519 and the ML-DSA-65 halves both verify; never raises."""
    if len(public) != PUBLIC_SIZE or len(signature) != SIG_SIZE:
        return False
    if not ed25519.verify(public[:ED25519_PUBLIC_SIZE], message, signature[:ED25519_SIG_SIZE]):
        return False
    return legatto_pq.verify(public[ED25519_PUBLIC_SIZE:], message, signature[ED25519_SIG_SIZE:])
