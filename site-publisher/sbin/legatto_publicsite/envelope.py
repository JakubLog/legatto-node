"""Outer check of envelope LGF2 before anything reaches the process that holds
the office form key (R9 defence in depth).

Layout (legatto-app packages/public-submission/SPEC.md §5, Worker
worker/src/envelope.ts):
  0 magic "LGF2" | 4 version=2 | 5 kind (1 submission, 2 selftest)
  6 office_kid[8] | 14 signer_kid[8] | 22 received_at u64be ms
  30 sig[3373] = HS1(worker, "legatto-forms-v2\\0" || bytes[0:30] || meta_ct || ct)
  3403 meta_ct[1648] | 5051 ct[25712]          total 30 763 bytes

The gate runs the SPEC stages parse, signer and signature, then the office key
id and the age. It never decrypts: it needs only public keys, the office key
ids the processor can open (keys/*.json) and the Worker HS1 keys in signers.d.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import common, ed25519, hs1

FORMAT = "LGF2"  # contract: legatto_forms_envelope
MAGIC = FORMAT.encode()
VERSION = 2
KINDS = {1: "submission", 2: "selftest"}
SIGNED_HEADER_SIZE = 30
META_OFFSET = SIGNED_HEADER_SIZE + hs1.SIG_SIZE  # 3403
META_CT_SIZE = 1648  # XS1(pad512(meta)): 512 + 1136
CT_OFFSET = META_OFFSET + META_CT_SIZE  # 5051
FORM_CT_SIZE = 25712  # XS1(pad24576(form)): 24576 + 1136
ENVELOPE_SIZE = CT_OFFSET + FORM_CT_SIZE  # 30763
SIGNATURE_DOMAIN = b"legatto-forms-v2\x00"
MAX_AGE_MS = 16 * 24 * 3600 * 1000
MAX_FUTURE_MS = 10 * 60 * 1000

# Office form key (keys/current.json = /data/form-key.json of the site): X-Wing public key.
FORM_KEY_ALG = "xwing"
FORM_KEY_PUBLIC_SIZE = 1216

# legatto-intake keygen and legatto-worker-deploy: the installed release speaks
# another envelope format than these host tools (bundle.json "envelope", or the
# app's keygen answer). Roles treat it as "waiting for the release".
EXIT_OTHER_ENVELOPE = 5


@dataclass(frozen=True)
class Verdict:
    ok: bool
    reason: str  # "ok" or a quarantine reason shared with the app processor (SPEC §5)
    kind: str | None = None
    digest: str | None = None  # sha256 of the whole envelope (replay ledger key)
    received_at_ms: int | None = None


def require_format(found: Any, where: str) -> None:
    """Exit 5 unless `found` (the release's envelope format) is the one these tools speak."""
    if found != FORMAT:
        spoken = found if isinstance(found, str) and found else "LGF1 (no envelope field)"
        common.fail(f"{where} speaks envelope {spoken}, these host tools speak {FORMAT}; "
                    f"waiting for a release with {FORMAT}", EXIT_OTHER_ENVELOPE)


def parse_form_key(data: Any) -> bytes | None:
    """Public key of a form-key document {"v":2,"kid","alg":"xwing","pub"}, None when malformed."""
    if not isinstance(data, dict) or data.get("v") != 2 or data.get("alg") != FORM_KEY_ALG:
        return None
    try:
        pub = base64.b64decode(str(data.get("pub", "")), validate=True)
    except binascii.Error:
        return None
    if len(pub) != FORM_KEY_PUBLIC_SIZE or data.get("kid") != hs1.key_id(pub).hex():
        return None
    return pub


def form_key_document(pub: bytes) -> dict[str, Any]:
    return {"v": 2, "kid": hs1.key_id(pub).hex(), "alg": FORM_KEY_ALG, "pub": base64.b64encode(pub).decode()}


def read_current_form_key() -> dict[str, Any]:
    """intake_etc/keys/current.json; exit 4 when missing or not an LGF2 (X-Wing) key."""
    target = common.path(common.P_INTAKE_ETC) / "keys" / "current.json"
    data = common.read_json(target)
    if parse_form_key(data) is None:
        common.fail(f"{target} is missing or not an X-Wing form key; run legatto-intake keygen",
                    common.EXIT_PRECONDITION)
    return data


def read_hs1_public(target: Path) -> bytes | None:
    """base64 of a raw HS1 public key (1984 bytes) with a valid Ed25519 point, else None."""
    try:
        pub = base64.b64decode(target.read_text(encoding="ascii").strip(), validate=True)
    except (OSError, binascii.Error, UnicodeDecodeError):
        return None
    if len(pub) != hs1.PUBLIC_SIZE or not ed25519.valid_public_key(pub[:hs1.ED25519_PUBLIC_SIZE]):
        return None
    return pub


def load_signers(directory: Path) -> dict[bytes, bytes]:
    """signers.d/*.pub: base64 of the raw Worker HS1 public key -> {kid: pub}; other files are ignored."""
    signers: dict[bytes, bytes] = {}
    if not directory.is_dir():
        return signers
    for entry in sorted(directory.glob("*.pub")):
        pub = read_hs1_public(entry)
        if pub is not None:
            signers[hs1.key_id(pub)] = pub
    return signers


def check(body: bytes, office_kids: set[bytes], signers: dict[bytes, bytes], now_ms: int) -> Verdict:
    digest = hashlib.sha256(body).hexdigest()
    if len(body) != ENVELOPE_SIZE:
        return Verdict(False, "bad_size", digest=digest)
    if body[0:4] != MAGIC:
        return Verdict(False, "bad_magic", digest=digest)
    if body[4] != VERSION:
        return Verdict(False, "bad_version", digest=digest)
    if body[5] not in KINDS:
        return Verdict(False, "bad_kind", digest=digest)
    kind = KINDS[body[5]]
    received_at = int.from_bytes(body[22:30], "big")
    signer = signers.get(body[14:22])
    if signer is None:
        return Verdict(False, "unknown_signer", kind, digest, received_at)
    signed = SIGNATURE_DOMAIN + body[0:SIGNED_HEADER_SIZE] + body[META_OFFSET:]
    if not hs1.verify(signer, signed, body[SIGNED_HEADER_SIZE:META_OFFSET]):
        return Verdict(False, "bad_signature", kind, digest, received_at)
    if body[6:14] not in office_kids:
        return Verdict(False, "unknown_office_kid", kind, digest, received_at)
    if received_at < now_ms - MAX_AGE_MS or received_at > now_ms + MAX_FUTURE_MS:
        return Verdict(False, "expired", kind, digest, received_at)
    return Verdict(True, "ok", kind, digest, received_at)
