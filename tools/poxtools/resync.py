"""Verifier side of the counter query (tfm_pox_request.h).

The verifier sends a query protected like a request; the device answers
with the highest request counter it has stored in ITS, under its token
key, bound to the query's nonce. resync() checks that reply and returns
the next sequence number to sign with.

The reply passes through the NS app, so it is checked like a token: a
relay that could report an arbitrary counter could push the verifier to
sign a request at INT64_MAX, after which the device can never accept
another request.
"""

import hashlib
import hmac
from pathlib import Path

from . import creds, env

INT64_MAX = (1 << 63) - 1
# The verifier refuses to resync this close to the top: a counter here
# leaves no room for further requests.
RESYNC_CEILING = INT64_MAX - 1

KEYS = env.TOOLS / "verifier" / "keys"
COSE_SIGN1, COSE_MAC0 = 18, 17
ALG_ES256, ALG_HMAC256 = -7, 5


class ResyncError(ValueError):
    """The reply cannot be trusted; do not move the verifier's counter."""


def _token_key(mac):
    if mac:
        return (KEYS / "symmetric_key.bin").read_bytes()
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    priv = load_pem_private_key((KEYS / "private_key.pem").read_bytes(), None)
    return priv.public_key()


def verify_reply(reply: bytes, nonce: bytes, mac: bool, key=None) -> int:
    """The counter in a device reply; ResyncError if the COSE protection,
    the nonce or the reply marker does not check out."""
    import cbor2

    try:
        msg = cbor2.loads(reply)
    except Exception as e:
        raise ResyncError(f"reply is not CBOR: {e}") from None
    want_tag = COSE_MAC0 if mac else COSE_SIGN1
    if not isinstance(msg, cbor2.CBORTag) or msg.tag != want_tag:
        raise ResyncError(f"reply is not a COSE_{'Mac0' if mac else 'Sign1'}")
    if not (isinstance(msg.value, list) and len(msg.value) == 4):
        raise ResyncError("malformed COSE array")
    prot, _unprot, payload, tag = msg.value
    if not all(isinstance(x, bytes) for x in (prot, payload, tag)):
        raise ResyncError("malformed COSE array")
    try:
        alg = cbor2.loads(prot).get(1) if prot else None
    except Exception:
        alg = None
    if alg != (ALG_HMAC256 if mac else ALG_ES256):
        raise ResyncError(f"unexpected COSE algorithm {alg}")

    key = _token_key(mac) if key is None else key
    ctx = "MAC0" if mac else "Signature1"
    tbs = cbor2.dumps([ctx, prot, b"", payload])
    if mac:
        good = hmac.compare_digest(
            hmac.new(key, tbs, hashlib.sha256).digest(), tag)
    else:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import (
            encode_dss_signature,
        )
        if len(tag) != 64:
            raise ResyncError("ES256 signature must be 64 bytes")
        der = encode_dss_signature(int.from_bytes(tag[:32], "big"),
                                   int.from_bytes(tag[32:], "big"))
        try:
            key.verify(der, tbs, ec.ECDSA(hashes.SHA256()))
            good = True
        except InvalidSignature:
            good = False
    if not good:
        raise ResyncError("reply signature/tag invalid")

    try:
        body = cbor2.loads(payload)
    except Exception:
        raise ResyncError("reply payload is not CBOR") from None
    if not isinstance(body, dict):
        raise ResyncError("reply payload is not a map")
    if body.get(creds.LABEL_SEQ_SYNC) != creds.SEQ_SYNC_REPLY:
        raise ResyncError("not a counter reply (marker missing)")
    if body.get(creds.LABEL_NONCE) != nonce:
        raise ResyncError("reply does not answer this query (nonce)")
    seq = body.get(creds.LABEL_SEQ)
    if not isinstance(seq, int) or isinstance(seq, bool) or not 0 <= seq <= INT64_MAX:
        raise ResyncError(f"bad counter value {seq!r}")
    return seq


def resync(reply: bytes, nonce: bytes, mac: bool, key=None) -> int:
    """The next sequence number to sign with after a checked reply."""
    seq = verify_reply(reply, nonce, mac, key)
    if seq >= RESYNC_CEILING:
        raise ResyncError(f"device counter {seq} is at the ceiling; "
                          "refusing to resync")
    return seq + 1


def replies(log: Path):
    """(path name, reply bytes) for each 'counter reply' line the device
    printed in S19."""
    import re
    out = []
    for line in Path(log).read_text(errors="replace").splitlines():
        m = re.search(r"counter reply \((\w+)\): ([0-9a-fA-F]+)", line)
        if m:
            out.append((m.group(1), bytes.fromhex(m.group(2))))
    return out
