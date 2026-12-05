"""``warden verify``: fail-closed certificate verification (blueprint §3.9.3, docs/API.md).

Steps, always reported in this order with these names. ``ok`` is ``True``, ``False``, or ``None`` (skipped
because an input was not supplied or an earlier step failed):

1. ``trust_root``: the key comes from the verifier's trust root, never from the envelope (``keyid`` is a hint).
2. ``signature``: exactly one signature, standard base64, Ed25519 over the DSSE PAE.
3. ``payload_type``: ``application/vnd.in-toto+json``.
4. ``parse_once``: the verified bytes are parsed once, rejecting duplicate keys, floats, NaN and non-objects.
5. ``statement``: ``_type`` and ``predicateType`` checked *inside* the signed bytes (CVE-2022-35929 class).
6. ``subject``: a supplied ``patch.diff`` must match the subject digest; a mismatch fails (CVE-2026-31830 class).
7. ``blast_radius``: the signed pre/post-patch manifest (X9) is recomputed offline: the per-file pre-image hashes
   to ``preTree``, applying the changed files hashes to ``postTree`` (= the ``tree`` subject), and every changed path
   lies inside the declared allowed scope. Skipped (``None``) for certificates issued before manifests existed.
8. ``transcript``: a supplied transcript must match the signed digest (sha256 over its JCS bytes).
9. ``witness_reeval``: the Witness is re-evaluated **offline** from the transcript (holdout, inputs, outputs,
   lifted cases) with ``witness_runtime.evaluate``. No agent code runs, so this check is EXACT. The recomputed
   per-property results must equal the signed transcript's, and the verdict must equal the signed tier.

``ok`` (overall) is true only if no step failed. A FAILED certificate can verify ``ok``: it is an authentic
negative result.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from kernel.assemble.policy import check_blast_radius
from kernel.cert import dsse, jcs
from kernel.cert import statement as st
from kernel.cert.keys import TrustRoot

STEPS = ("trust_root", "signature", "payload_type", "parse_once", "statement", "subject", "blast_radius",
         "transcript", "witness_reeval")


@dataclass
class Step:
    name: str
    ok: bool | None
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass
class VerifyReport:
    steps: list[Step] = field(default_factory=list)
    statement: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return all(s.ok is not False for s in self.steps) and len(self.steps) == len(STEPS)

    @property
    def first_failure(self) -> str | None:
        return next((s.name for s in self.steps if s.ok is False), None)

    @property
    def tier_line(self) -> str:
        return st.tier_line(self.statement) if self.statement is not None and self.ok else "UNVERIFIED"

    def to_json(self) -> dict[str, Any]:
        return {"ok": self.ok, "tier_line": self.tier_line, "steps": [s.to_json() for s in self.steps],
                "first_failure": self.first_failure}


class _Dup(ValueError):
    pass


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _Dup(f"duplicate key {k!r}")
        out[k] = v
    return out


def _reject_float(text: str) -> Any:
    raise ValueError(f"float {text!r} in a signed object")


def _reject_constant(text: str) -> Any:
    raise ValueError(f"non-finite constant {text!r}")


def parse_strict(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_float=_reject_float,
                      parse_constant=_reject_constant)


def verify(envelope: Mapping[str, Any], *, trust_root: TrustRoot, transcript: Mapping[str, Any] | None = None,
           patch_diff: bytes | None = None) -> VerifyReport:
    rep = VerifyReport()

    def add(name: str, ok: bool | None, detail: str) -> bool:
        rep.steps.append(Step(name, ok, detail))
        return ok is True

    def skip_rest(reason: str) -> VerifyReport:
        for name in STEPS[len(rep.steps):]:
            rep.steps.append(Step(name, None, f"skipped: {reason}"))
        return rep

    add("trust_root", True, f"keyid {trust_root.keyid[:16]}… (key from the trust root, not the envelope)")

    sigs = envelope.get("signatures")
    if not isinstance(sigs, list) or len(sigs) != 1 or not isinstance(sigs[0], Mapping):
        add("signature", False, f"exactly 1 signature required, got {len(sigs) if isinstance(sigs, list) else 0}")
        return skip_rest("signature failed")
    try:
        body = dsse.payload_bytes(envelope)
        sig = dsse.b64decode_std(sigs[0].get("sig"), "signature")
        ptype = envelope.get("payloadType")
        if not isinstance(ptype, str):
            raise dsse.EnvelopeError("payloadType is not a string")
    except dsse.EnvelopeError as exc:
        add("signature", False, str(exc))
        return skip_rest("signature failed")
    if not trust_root.verify(sig, dsse.pae(ptype, body)):
        add("signature", False, "Ed25519 signature does not verify over the PAE bytes")
        return skip_rest("signature failed")
    add("signature", True, "1 Ed25519 signature over PAE")

    if ptype != dsse.PAYLOAD_TYPE:
        add("payload_type", False, f"unexpected payloadType {ptype[:60]!r}")
        return skip_rest("payload type failed")
    add("payload_type", True, dsse.PAYLOAD_TYPE)

    try:
        doc = parse_strict(body)
        if not isinstance(doc, dict):
            raise ValueError("statement is not a JSON object")
    except (ValueError, UnicodeDecodeError) as exc:
        add("parse_once", False, str(exc)[:200])
        return skip_rest("parse failed")
    add("parse_once", True, "no duplicate keys, no floats")

    if doc.get("_type") != st.STATEMENT_TYPE or doc.get("predicateType") != st.PREDICATE_TYPE:
        add("statement", False, "_type or predicateType inside the signed bytes is wrong")
        return skip_rest("statement failed")
    pred = doc.get("predicate")
    if not isinstance(pred, dict):
        add("statement", False, "predicate is not an object")
        return skip_rest("statement failed")
    rep.statement = doc
    add("statement", True, "_type + predicateType inside signed bytes")

    subjects = {s.get("name"): s.get("digest", {}) for s in doc.get("subject", []) if isinstance(s, dict)}
    if patch_diff is None:
        add("subject", None, "skipped: no patch.diff supplied")
    else:
        want = subjects.get("patch.diff", {}).get("sha256")
        got = hashlib.sha256(patch_diff).hexdigest()
        add("subject", got == want, "patch.diff sha256 matches" if got == want else
            f"patch.diff sha256 mismatch: {got[:16]}… vs signed {str(want)[:16]}…")

    br = pred.get("blastRadius")
    if br is None:
        add("blast_radius", None, "skipped: certificate predates blast-radius manifests (legacy, single-file)")
    elif not isinstance(br, dict):
        add("blast_radius", False, "blastRadius is not an object")
    else:
        tree = subjects.get("tree", {}).get("sha256")
        br_ok, br_detail = check_blast_radius(br, tree if isinstance(tree, str) else None)
        add("blast_radius", br_ok, br_detail)

    signed_t = (pred.get("witnessTranscript") or {}).get("digest", {}).get("sha256")
    if transcript is None:
        add("transcript", None, "skipped: no transcript supplied")
        add("witness_reeval", None, "skipped: no transcript supplied")
        return rep
    try:
        got_t = hashlib.sha256(jcs.canonicalize(dict(transcript))).hexdigest()
    except jcs.JCSError as exc:
        add("transcript", False, f"transcript is not JCS-canonicalisable: {exc}")
        add("witness_reeval", None, "skipped: transcript failed")
        return rep
    if signed_t is None or got_t != signed_t:
        add("transcript", False, "transcript digest mismatch")
        add("witness_reeval", None, "skipped: transcript failed")
        return rep
    add("transcript", True, f"sha256 {got_t[:16]}… matches the signed digest")

    ok, detail = reevaluate(transcript, pred)
    add("witness_reeval", ok, detail)
    return rep


def reevaluate(transcript: Mapping[str, Any], predicate: Mapping[str, Any]) -> tuple[bool, str]:
    """Re-run the Witness predicates offline over the signed (inputs, outputs) and compare."""
    from witness_runtime import evaluate as ev

    try:
        src = base64.b64decode(str(transcript["holdout"]), validate=True)
        n = int(transcript["n"])
        inputs = list(transcript["inputs"])[:n]
        lifted = list(transcript.get("liftedCases", []))
        records = list(transcript["outputs"])
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        return False, f"transcript lacks re-evaluation material: {exc}"
    if not records:
        return False, "transcript has no outputs (the Witness never got agent values back)"
    try:
        result = ev.evaluate(src, inputs, records, lifted)
    except (ev.HoldoutInvalid, ValueError) as exc:
        return False, f"re-evaluation failed: {str(exc)[:160]}"
    if result["results"] != transcript.get("results") or result["lifted"] != transcript.get("lifted"):
        return False, "re-evaluated predicate results differ from the signed transcript"
    signed = predicate.get("tiers", {}).get("exact", {}).get("witness", {}).get("result")
    recomputed = "PASSED" if result["all_true"] else "FAILED"
    if signed != recomputed:
        return False, f"signed witness result {signed!r} but offline re-evaluation says {recomputed}"
    detail = f"{len(result['results'])} predicate checks + {len(lifted)} lifted cases re-evaluated: {recomputed}"
    contexts = transcript.get("contexts")
    if contexts is not None:  # X8 (absent in certificates from before the context gate)
        want = hashlib.sha256(jcs.canonicalize(records)).hexdigest()
        if not isinstance(contexts, list) or not contexts or any(
                not isinstance(c, Mapping) or c.get("outputsDigest") != want for c in contexts):
            return False, "a context dress's outputs differ from the Witness outputs"
        names = ", ".join(str(c.get("name")) for c in contexts)
        detail += f"; outputs identical in {len(contexts)} other contexts ({names})"
    return True, detail
