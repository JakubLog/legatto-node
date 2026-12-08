"""Post-quantum second signature of release documents (CONTRACT §4.7).

Next to every <document>.<signer-id>.sig of the namespaces in
const.PQ_NAMESPACES lies <document>.<signer-id>.pqsig, one line:

    legatto-pqsig-v1 ml-dsa-65 <base64 of 3309 bytes>\\n

a pure ML-DSA-65 signature (FIPS 204, no pre-hash) over the same document
bytes, context = the namespace in ASCII. The trust anchor pq_signers
(legatto_paths.pq_signers) holds one key per principal:

    <principal> ml-dsa-65 <base64 of the 1952-byte public key>

Verification is legatto_pq.verify (legatto_paths.lib_pq, pure Python; the
caller puts its directory on sys.path). Also imported by the vendor release
tools (release/lib/relcore.py), so: Python >= 3.9, standard library only.
"""

import base64
import binascii
import re

import legatto_pq

from . import const

PRINCIPAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}@[A-Za-z0-9.-]{1,253}$")


class PqFormatError(ValueError):
    pass


def _b64(text: str, size: int, what: str) -> bytes:
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise PqFormatError("%s: bad base64" % what) from exc
    if len(raw) != size:
        raise PqFormatError("%s: %d bytes, expected %d" % (what, len(raw), size))
    return raw


def parse_pq_signers_text(text: str, where: str = "pq_signers") -> dict:
    """{principal: 1952-byte public key}; any malformed line or a second key
    for the same principal raises PqFormatError (the anchor is all or nothing)."""
    keys = {}
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        tag = "%s:%d" % (where, no)
        if len(fields) != 3:
            raise PqFormatError("%s: expected '<principal> %s <base64>'" % (tag, const.PQ_ALG))
        principal, alg, key = fields
        if not PRINCIPAL_RE.match(principal):
            raise PqFormatError("%s: bad principal %r" % (tag, principal))
        if alg != const.PQ_ALG:
            raise PqFormatError("%s: algorithm %r, expected %s" % (tag, alg, const.PQ_ALG))
        if principal in keys:
            raise PqFormatError("%s: second key for %s" % (tag, principal))
        keys[principal] = _b64(key, legatto_pq.PUBLIC_KEY_BYTES, tag)
    return keys


def parse_pq_signers(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return parse_pq_signers_text(fh.read(), path)


def format_pq_signer(principal: str, public_key: bytes) -> str:
    return "%s %s %s\n" % (principal, const.PQ_ALG, base64.b64encode(public_key).decode("ascii"))


def parse_pqsig(data: bytes) -> bytes:
    """The raw 3309-byte signature of a .pqsig file."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PqFormatError("not ASCII") from exc
    if not text.endswith("\n") or "\n" in text[:-1]:
        raise PqFormatError("not one line")
    fields = text[:-1].split(" ")
    if len(fields) != 3 or fields[0] != const.PQSIG_MAGIC or fields[1] != const.PQ_ALG:
        raise PqFormatError("expected '%s %s <base64>'" % (const.PQSIG_MAGIC, const.PQ_ALG))
    return _b64(fields[2], legatto_pq.SIGNATURE_BYTES, "signature")


def format_pqsig(signature: bytes) -> bytes:
    if len(signature) != legatto_pq.SIGNATURE_BYTES:
        raise PqFormatError("signature: %d bytes, expected %d" % (len(signature), legatto_pq.SIGNATURE_BYTES))
    return ("%s %s %s\n" % (const.PQSIG_MAGIC, const.PQ_ALG,
                            base64.b64encode(signature).decode("ascii"))).encode("ascii")


def check(public_key: bytes, document: bytes, pqsig_file: bytes, namespace: str):
    """Return None when valid, else a short reason (never raises)."""
    try:
        signature = parse_pqsig(pqsig_file)
    except PqFormatError as exc:
        return "malformed (%s)" % exc
    if not legatto_pq.verify(public_key, document, signature, namespace.encode("ascii")):
        return "ML-DSA-65 signature invalid"
    return None
