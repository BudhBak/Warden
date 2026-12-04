"""Verification endpoints' logic on top of ``kernel.cert`` (docs/API.md): nothing is re-implemented here.

``verify`` runs the kernel's fail-closed verifier against the trust root the *server* holds. ``tamper`` flips one
byte (XOR 0x01) of the decoded payload, signature or transcript and then runs the very same verifier, so the UI can
show which step turns red.
"""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Mapping
from typing import Any, Literal

from api.errors import bad_request
from api.models import TamperOut, VerifyReportOut
from kernel.cert import dsse, jcs
from kernel.cert.keys import TrustRoot
from kernel.cert.verify import verify

MAX_FLIP_TRIES = 512


def run_verify(envelope: Mapping[str, Any], trust_root: TrustRoot, *, transcript: Mapping[str, Any] | None = None,
               patch_diff: bytes | None = None) -> VerifyReportOut:
    return VerifyReportOut.model_validate(
        verify(envelope, trust_root=trust_root, transcript=transcript, patch_diff=patch_diff).to_json())


def _flip(raw: bytes, offset: int | None) -> tuple[bytes, int, int, int]:
    if not raw:
        raise bad_request("the target is empty: there is no byte to flip")
    at = len(raw) // 2 if offset is None else offset
    if at >= len(raw):
        raise bad_request(f"offset {at} is outside the target ({len(raw)} bytes)")
    flipped = bytearray(raw)
    flipped[at] ^= 0x01
    return bytes(flipped), at, raw[at], flipped[at]


def _flip_transcript(transcript: Mapping[str, Any], offset: int | None) -> tuple[dict[str, Any], int, int, int]:
    """Flip one byte of the transcript's JCS bytes. The result must still be a JSON object, because that is what
    the verifier takes; a byte flip that breaks the syntax is refused for an explicit offset, and for the default
    offset the next flip position (wrapping) that keeps it parseable is used and reported back."""
    try:
        raw = jcs.canonicalize(dict(transcript))
    except jcs.JCSError as exc:
        raise bad_request(f"transcript is not canonicalisable: {exc}") from exc
    start = len(raw) // 2 if offset is None else offset
    # bounded: each candidate re-parses the whole transcript, so an unbounded scan is quadratic in its size
    tries = min(len(raw), MAX_FLIP_TRIES)
    candidates = [start] if offset is not None else [(start + i) % len(raw) for i in range(tries)]
    for at in candidates:
        flipped, at, before, after = _flip(raw, at)
        try:
            doc = json.loads(flipped.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(doc, dict):
            return doc, at, before, after
    raise bad_request("flipping that byte breaks the transcript's JSON syntax; choose another offset")


def run_tamper(envelope: Mapping[str, Any], trust_root: TrustRoot, *, transcript: Mapping[str, Any] | None,
               target: Literal["payload", "signature", "transcript"], offset: int | None,
               patch_diff: bytes | None = None) -> TamperOut:
    env = copy.deepcopy(dict(envelope))
    tx: Mapping[str, Any] | None = transcript
    try:
        if target == "payload":
            flipped, at, before, after = _flip(dsse.payload_bytes(env), offset)
            env["payload"] = base64.b64encode(flipped).decode("ascii")
        elif target == "signature":
            sigs = env.get("signatures")
            if not isinstance(sigs, list) or not sigs or not isinstance(sigs[0], dict):
                raise bad_request("the envelope has no signature to flip")
            flipped, at, before, after = _flip(dsse.b64decode_std(sigs[0].get("sig"), "signature"), offset)
            sigs[0]["sig"] = base64.b64encode(flipped).decode("ascii")
        else:
            if transcript is None:
                raise bad_request("target 'transcript' needs a transcript in the request")
            tx, at, before, after = _flip_transcript(transcript, offset)
    except dsse.EnvelopeError as exc:
        raise bad_request(f"envelope is malformed: {exc}") from exc
    return TamperOut(target=target, offset=at, before=f"{before:02x}", after=f"{after:02x}",
                     report=run_verify(env, trust_root, transcript=tx, patch_diff=patch_diff))
