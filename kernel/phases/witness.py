"""The WITNESS phase: the per-run batch protocol (blueprint §3.7.2) with the attribution rules D7-D9 (§3.7.3).

    1. C  (fresh, witness image, never holds agent bytes) generates the inputs from the seed.
    2. K  relays them to B′ (fresh, SUT image, assembled tree read-only, no network).
    3. B′ calls the target for every input, then for every lifted-assertion input, and emits JSONL.
    4. K  strict-parses the stream (any violation is RED).
    5. K  relays (inputs, outputs, lifted cases) to a fresh C, which evaluates the predicates and compares the
          lifted cases. Agent values are never compared inside a VM that ran agent code.
    6. K  signs ``JCS({holdoutDigest, seed, inputs, outputs, results})``; the digest is recorded.

Attribution: the inputs are fixed before contact. A failure while generating them, or while creating/filling
B′ before the harness has started, is ``WITNESS_INFRA_PRE_CONTACT``. Once the harness has written its nonce
marker (immediately before it imports agent code), agent code may have run, and *everything* that goes wrong
is RED: a harness exception, a parser violation, a timeout, a sandbox death, a hung or failing evaluator. The
Patcher learns one bit. The one exception is the creation of the evaluation sandbox C: it fails before any agent
value has been uploaded to it, so the agent cannot have caused it, and it is reported as infra.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from kernel.cert import jcs
from kernel.fsm import Ev
from kernel.phases.holdout import (
    HARD_FAIL_EXC,
    Holdout,
    PlumbingError,
    c_evaluate,
    c_generate,
    sut_run,
    upload_harness,
    upload_holdout,
)
from kernel.phases.lift import LiftedCase
from kernel.sandboxes.base import ImageRef, Phase, SandboxError, SandboxProvider
from witness_runtime.strictjson import MAX_TOTAL_BYTES, StrictJSONError, dumps, parse_outputs

PREVIEW_CHARS = 200


@dataclass(frozen=True)
class WitnessOutcome:
    event: Ev  # WITNESS_GREEN | WITNESS_RED | WITNESS_INFRA_PRE_CONTACT
    payload: dict[str, Any]  # JSON-safe; kernel-side evidence only, never shown to the Patcher
    transcript: dict[str, Any]  # JCS-safe {holdoutDigest, seed, inputs, outputs, results}


def _preview(obj: Any) -> str:
    """A clipped, ASCII-escaped rendering: agent-controlled values enter evidence only in this form."""
    return json.dumps(obj, ensure_ascii=True, sort_keys=True)[:PREVIEW_CHARS]


def _clip_text(raw: bytes) -> str:
    return raw[:PREVIEW_CHARS].decode("utf-8", errors="backslashreplace").encode("ascii", "backslashreplace").decode()


def run_witness(
    provider: SandboxProvider,
    witness_image: ImageRef,
    sut_image: ImageRef,
    assembled_files: Mapping[str, bytes],
    holdout: Holdout,
    lifted: list[LiftedCase],
    *,
    seed: int,
    n: int = 100,
    per_call_timeout_ms: int = 2000,
    lifted_total: int | None = None,
) -> WitnessOutcome:
    """Run the batch protocol for one patched tree. ``lifted_total`` is the number of F2P asserts the lifter
    saw (for the ``k/n`` label); it defaults to ``len(lifted)``."""
    func = holdout.target.func
    if any(c.target != func for c in lifted):
        raise ValueError("lifted cases must all target the holdout's function")
    t0 = time.monotonic()
    timings: dict[str, int] = {}
    hd = holdout.digest().hex()
    label = f"{len(lifted)}/{len(lifted) if lifted_total is None else lifted_total}"
    transcript: dict[str, Any] = {"holdoutDigest": hd, "seed": str(seed), "inputs": [], "outputs": [], "results": []}

    def lap(name: str, since: float) -> float:
        now = time.monotonic()
        timings[name] = int((now - since) * 1000)
        return now

    def finish(event: Ev, **extra: Any) -> WitnessOutcome:
        timings["total"] = int((time.monotonic() - t0) * 1000)
        payload: dict[str, Any] = {
            "transcript_sha256": hashlib.sha256(jcs.canonicalize(transcript)).hexdigest(),
            "n": len(transcript["inputs"]) - len(lifted) if transcript["inputs"] else 0,
            "lifted": label,
            "failures": 0,
            "smallest_failing": None,
            "timings_ms": dict(timings),
        }
        payload.update(extra)
        return WitnessOutcome(event, payload, transcript)

    def infra(reason: str) -> WitnessOutcome:
        return finish(Ev.WITNESS_INFRA_PRE_CONTACT, reason=reason, contact=False)

    def red(reason: str, **extra: Any) -> WitnessOutcome:
        extra.setdefault("failures", 1)
        return finish(Ev.WITNESS_RED, reason=reason, contact=True, **extra)

    # 1. inputs are generated and fixed before any agent code can run
    mark = time.monotonic()
    try:
        with provider.create(Phase.WITNESS, witness_image) as c:
            gen = c_generate(c, holdout, seed, n)
    except (SandboxError, PlumbingError) as exc:
        return infra(f"input generation failed: {getattr(exc, 'code', type(exc).__name__)}")
    batch: list[dict[str, Any]] = [*gen, *(dict(case.kwargs) for case in lifted)]
    inputs_raw = dumps(batch)
    if len(inputs_raw) > MAX_TOTAL_BYTES:
        return infra("generated batch exceeds the transcript size limit")
    transcript["inputs"] = batch
    mark = lap("gen", mark)

    # 2-3. B′: create and fill. Failures up to here are pre-contact.
    nonce = secrets.token_hex(8)
    try:
        b = provider.create(Phase.SUT, sut_image)
    except SandboxError as exc:
        return infra(f"B' creation failed: {type(exc).__name__}")
    with b:
        try:
            upload_harness(b)
            b.upload_tree(dict(assembled_files), "/w/tree")
            b.upload_tree({"inputs.json": inputs_raw}, "/w/in")
        except SandboxError as exc:
            return infra(f"B' upload failed: {type(exc).__name__}")
        try:
            run = sut_run(
                b, "/w/tree", holdout.target, "/w/in/inputs.json", per_call_timeout_ms=per_call_timeout_ms,
                nonce=nonce, n_calls=len(batch),
            )
        except SandboxError as exc:  # includes SandboxDead: the exec began, so agent code may have run
            return red("sandbox died during the run", detail=type(exc).__name__)
    mark = lap("sut", mark)

    # attribution (D7-D9)
    if run.timed_out:
        return red("wall-clock timeout in B'", stderr_preview=_clip_text(run.stderr))
    if not run.started:
        return infra(f"harness did not start (exit {run.exit_code})")
    if run.exit_code != 0:
        return red(f"harness exited {run.exit_code}", stderr_preview=_clip_text(run.stderr))
    # 4. strict parse
    try:
        records = parse_outputs(run.stdout, len(batch))
    except StrictJSONError as exc:
        return red(f"output violates the strict codec: {exc.code}", stderr_preview=_clip_text(run.stderr))
    transcript["outputs"] = records
    hard = [r for r in records if r["ok"] is False and r["exc_type"] in HARD_FAIL_EXC]
    if hard:
        first = hard[0]
        return red(
            f"harness-level failure: {first['exc_type']}", failures=len(hard),
            smallest_failing={"index": first["i"], "input": _preview(batch[first["i"]]), "record": _preview(first)},
        )

    # 5. evaluate in a fresh C
    try:
        c2 = provider.create(Phase.WITNESS, witness_image)
    except SandboxError as exc:
        return infra(f"evaluation sandbox creation failed: {type(exc).__name__}")
    with c2:
        try:
            upload_holdout(c2, holdout.source)
            result = c_evaluate(c2, "w", gen, run.stdout, [case.to_json() for case in lifted])
        except (PlumbingError, SandboxError) as exc:
            return red(f"evaluation failed: {getattr(exc, 'code', type(exc).__name__)}")
    lap("eval", mark)
    transcript["results"] = result["results"]
    transcript["lifted"] = result["lifted"]
    if result["all_true"]:
        return finish(Ev.WITNESS_GREEN, failures=0, contact=True)
    small = result.get("smallest")
    preview = None
    if isinstance(small, dict):
        preview = {
            "kind": _preview(small.get("kind")), "prop": _preview(small.get("prop")), "index": small.get("index"),
            "input": _preview(small.get("input")), "record": _preview(small.get("record")),
        }
    return red("predicate false", failures=len(result["failing"]), smallest_failing=preview)
