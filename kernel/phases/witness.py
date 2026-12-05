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

import base64
import hashlib
import json
import secrets
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from kernel.cert import jcs
from kernel.fsm import Ev
from kernel.phases import context as ctxmod
from kernel.phases.holdout import (
    HARD_FAIL_EXC,
    Holdout,
    PlumbingError,
    PrewarmedEval,
    c_generate,
    sut_run,
    upload_harness,
)
from kernel.phases.lift import LiftedCase
from kernel.phases.perturb import nondeterministic, perturb
from kernel.sandboxes.base import ImageRef, Phase, Sandbox, SandboxError, SandboxProvider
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


def _reap(sb: Sandbox) -> None:
    """Tear down C/C2 off the critical path. They never hold agent bytes (X4), so nothing depends on *when* they
    die; a non-daemon thread makes the interpreter wait for the teardown at exit. B' is always killed inline."""
    import threading

    threading.Thread(target=sb.kill, name="warden-reap").start()


class _Prefetch:
    """A fresh single-use sandbox created in the background (warm witness: container creation overlaps the
    previous stage). Still X3: created for this run only, used once, never shared; ``discard`` kills it unused."""

    def __init__(self, pool: ThreadPoolExecutor, provider: SandboxProvider, phase: Phase, image: ImageRef) -> None:
        self._f: Future[Sandbox] = pool.submit(provider.create, phase, image)
        self._taken = False

    def take(self) -> Sandbox:
        self._taken = True
        return self._f.result()  # re-raises the creation's SandboxError

    def discard(self) -> None:
        if self._taken:
            return
        self._taken = True
        try:
            sb = self._f.result()
        except Exception:  # a failed prefetch has nothing to clean up
            return
        _reap(sb)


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
    perturbation: bool = True,
    contexts: bool = True,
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
    # The transcript carries everything an offline verifier needs to re-run the predicates (blueprint §3.9.3 step 8):
    # the holdout source, the generated-input count and the lifted cases. No agent bytes, only agent values.
    transcript: dict[str, Any] = {"holdoutDigest": hd, "holdout": base64.b64encode(holdout.source).decode(),
                                  "seed": str(seed), "n": 0, "inputs": [], "outputs": [], "results": [],
                                  "liftedCases": [case.to_json() for case in lifted]}

    counts = {"generated": 0}  # Hypothesis-generated inputs (perturbation inputs are reported separately)

    def lap(name: str, since: float) -> float:
        now = time.monotonic()
        timings[name] = int((now - since) * 1000)
        return now

    def finish(event: Ev, **extra: Any) -> WitnessOutcome:
        timings["total"] = int((time.monotonic() - t0) * 1000)
        payload: dict[str, Any] = {
            "transcript_sha256": hashlib.sha256(jcs.canonicalize(transcript)).hexdigest(),
            "n": counts["generated"],
            "batch": len(transcript["inputs"]),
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

    pool = ThreadPoolExecutor(max_workers=7, thread_name_prefix="witness-prefetch")
    warm = [_Prefetch(pool, provider, Phase.WITNESS, witness_image), _Prefetch(pool, provider, Phase.SUT, sut_image),
            _Prefetch(pool, provider, Phase.WITNESS, witness_image)]
    # X8: two more fresh B′ sandboxes for the context dresses (kernel/phases/context.GROUPS), created alongside
    warm_dress = [_Prefetch(pool, provider, Phase.SUT, sut_image) for _ in ctxmod.GROUPS] if contexts else []
    try:
        return _run_batch(assembled_files, holdout, lifted, seed=seed, n=n, per_call_timeout_ms=per_call_timeout_ms,
                          perturbation=perturbation, warm_c=warm[0], warm_b=warm[1], warm_c2=warm[2],
                          warm_dress=warm_dress, pool=pool, transcript=transcript, finish=finish, infra=infra,
                          red=red, lap=lap, counts=counts)
    finally:
        for w in [*warm, *warm_dress]:
            w.discard()
        pool.shutdown(wait=True)


def _run_batch(
    assembled_files: Mapping[str, bytes], holdout: Holdout, lifted: list[LiftedCase], *, seed: int, n: int,
    per_call_timeout_ms: int, perturbation: bool, warm_c: _Prefetch, warm_b: _Prefetch, warm_c2: _Prefetch,
    warm_dress: list[_Prefetch], pool: ThreadPoolExecutor,
    transcript: dict[str, Any], finish: Callable[..., WitnessOutcome],
    infra: Callable[[str], WitnessOutcome], red: Callable[..., WitnessOutcome], lap: Callable[[str, float], float],
    counts: dict[str, int],
) -> WitnessOutcome:
    # 0. the fresh evaluation sandbox C2 gets the holdout and starts its evaluator first; the interpreter
    #    imports Hypothesis while C generates and B' runs, then waits for inputs + outputs (warm witness,
    #    kernel/phases/holdout.PrewarmedEval). Nothing is evaluated before the outputs exist.
    try:
        c2 = warm_c2.take()
    except SandboxError as exc:
        return infra(f"evaluation sandbox creation failed: {type(exc).__name__}")
    try:
        try:
            prewarmed = PrewarmedEval(c2, holdout.source, "w", [case.to_json() for case in lifted])
        except (SandboxError, PlumbingError) as exc:
            return infra(f"evaluation sandbox setup failed: {getattr(exc, 'code', type(exc).__name__)}")
        # 1. inputs are generated and fixed before any agent code can run
        mark = time.monotonic()
        try:
            c = warm_c.take()
            try:
                gen = c_generate(c, holdout, seed, n)
            finally:
                _reap(c)
        except (SandboxError, PlumbingError) as exc:
            return infra(f"input generation failed: {getattr(exc, 'code', type(exc).__name__)}")
        counts["generated"] = len(gen)
        pairs: list[tuple[int, int]] = []
        pert_info: dict[str, Any] = {}
        near_keys: frozenset[bytes] = frozenset()
        if perturbation:
            # boundary neighbours of the lifted inputs + repeated inputs, shuffled by the seed (kernel/phases/perturb)
            pert = perturb(seed, gen, [dict(case.kwargs) for case in lifted])
            gen, pairs, near_keys = pert.inputs, pert.duplicate_pairs, pert.neighbour_keys
            pert_info = {"inputs": pert.neighbours, "duplicates": pert.inserted, "pairs": len(pairs), "failures": 0,
                         "nondeterministic": 0}
        batch: list[dict[str, Any]] = [*gen, *(dict(case.kwargs) for case in lifted)]
        inputs_raw = dumps(batch)
        if len(inputs_raw) > MAX_TOTAL_BYTES:
            return infra("generated batch exceeds the transcript size limit")
        transcript["inputs"] = batch
        transcript["n"] = len(gen)
        mark = lap("gen", mark)

        # X8: the same inputs in every other execution context, concurrently with B′ (kernel/phases/context)
        def dresses(warm: _Prefetch, group: tuple[ctxmod.DressName, ...]) -> list[ctxmod.DressRun]:
            try:
                sb = warm.take()
            except SandboxError as exc:
                return [ctxmod.DressRun(group[0], infra=f"context sandbox creation failed: {type(exc).__name__}")]
            target = holdout.target
            return ctxmod.run_dresses(sb, assembled_files, target.harness_spec(), target.source_root, inputs_raw,
                                      len(batch), per_call_timeout_ms=per_call_timeout_ms, dresses=group)

        dress_runs = [pool.submit(dresses, w, g) for w, g in zip(warm_dress, ctxmod.GROUPS, strict=False)]

        # 2-3. B′: create and fill. Failures up to here are pre-contact.
        nonce = secrets.token_hex(8)
        try:
            b = warm_b.take()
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
        flips = nondeterministic(records, pairs)
        if flips:
            first_i, again = flips[0]
            pert_info["nondeterministic"] = len(flips)
            return red("metamorphic: the same input gave different outputs", failures=len(flips),
                       perturbation=pert_info,
                       smallest_failing={"index": again, "input": _preview(batch[again]),
                                         "record": _preview(records[again]), "first": _preview(records[first_i])})
        hard = [r for r in records if r["ok"] is False and r["exc_type"] in HARD_FAIL_EXC]
        if hard:
            first = hard[0]
            return red(
                f"harness-level failure: {first['exc_type']}", failures=len(hard),
                smallest_failing={"index": first["i"], "input": _preview(batch[first["i"]]), "record": _preview(first)},
            )

        # 5. evaluate in the fresh, pre-warmed C2 (its interpreter has been importing Hypothesis since step 2)
        try:
            result = prewarmed.finish(gen, run.stdout)
        except (PlumbingError, SandboxError) as exc:
            return red(f"evaluation failed: {getattr(exc, 'code', type(exc).__name__)}")
        lap("eval", mark)
    finally:
        _reap(c2)
    transcript["results"] = result["results"]
    transcript["lifted"] = result["lifted"]
    ctx: ctxmod.Verdict | None = None
    if dress_runs:
        order = {name: k for k, name in enumerate(ctxmod.DRESSES)}
        runs = sorted((r for f in dress_runs for r in f.result()), key=lambda r: order[r.name])
        ctx = ctxmod.compare(records, batch, runs)
        if ctx.infra is not None:
            return infra(ctx.infra)
    if pert_info:
        bad_near = {f["i"] for f in result["failing"] if f.get("kind") == "prop" and dumps(gen[f["i"]]) in near_keys}
        pert_info["failures"] = len(bad_near)
        pert_info["only_neighbours_failed"] = bool(bad_near) and all(
            f.get("kind") == "prop" and dumps(gen[f["i"]]) in near_keys for f in result["failing"])
    extra_p: dict[str, Any] = {"perturbation": pert_info} if pert_info else {}
    if ctx is not None:
        extra_p["context"] = ctx.info
    if result["all_true"] and ctx is not None and not ctx.agree:
        # every property held on the Witness batch, yet the same inputs gave other values in another context
        return red(ctx.reason or "context divergence", failures=ctx.info.get("divergent") or 1,
                   smallest_failing=ctx.first, **extra_p)
    if result["all_true"]:
        if ctx is not None:
            digest = ctxmod.records_digest(records)
            transcript["contexts"] = [{"name": name, "outputsDigest": digest} for name in ctx.info["dresses"]]
        return finish(Ev.WITNESS_GREEN, failures=0, contact=True, **extra_p)
    small = result.get("smallest")
    preview = None
    if isinstance(small, dict):
        preview = {
            "kind": _preview(small.get("kind")), "prop": _preview(small.get("prop")), "index": small.get("index"),
            "input": _preview(small.get("input")), "record": _preview(small.get("record")),
        }
    return red("predicate false", failures=len(result["failing"]), smallest_failing=preview, **extra_p)
