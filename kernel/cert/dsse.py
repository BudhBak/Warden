"""DSSE v1 envelopes with exactly one Ed25519 signature (blueprint §3.9.1).

``PAE = "DSSEv1" SP len(type) SP type SP len(body) SP body`` with ASCII decimal byte lengths, no leading zeros.
The certificate id is ``sha256(PAE)``, never the signature (signatures are malleable identifiers).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Mapping
from typing import Any

from kernel.cert.keys import SigningKey

PAYLOAD_TYPE = "application/vnd.in-toto+json"


class EnvelopeError(ValueError):
    pass


def pae(payload_type: str, body: bytes) -> bytes:
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def b64decode_std(text: Any, what: str) -> bytes:
    """Standard base64 only (with padding): url-safe or unpadded encodings are rejected, not normalised."""
    if not isinstance(text, str):
        raise EnvelopeError(f"{what} is not a string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise EnvelopeError(f"{what} is not standard base64") from exc


def sign(body: bytes, key: SigningKey, payload_type: str = PAYLOAD_TYPE) -> dict[str, Any]:
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(body).decode("ascii"),
        "signatures": [{"keyid": key.keyid, "sig": base64.b64encode(key.sign(pae(payload_type, body))).decode()}],
    }


def payload_bytes(envelope: Mapping[str, Any]) -> bytes:
    return b64decode_std(envelope.get("payload"), "payload")


def cert_id(envelope: Mapping[str, Any]) -> bytes:
    pt = envelope.get("payloadType")
    if not isinstance(pt, str):
        raise EnvelopeError("payloadType is not a string")
    return hashlib.sha256(pae(pt, payload_bytes(envelope))).digest()
