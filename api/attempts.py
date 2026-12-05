"""The escalation timeline of a run: one entry per patch attempt, built from the journal alone.

Every number here comes from a finished journal step (``assemble/{n}``, ``oracle/{n}/{retry}``,
``witness/{n}/{retry}``) or an ``fsm.transition`` event, so the timeline of a finished run is as durable and
replayable as its hash chain; nothing is recomputed."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Literal
from uuid import UUID

from api.models import AttemptAssemble, AttemptGate, AttemptOut
from api.store import list_patches
from kernel.db.conn import Conn
from kernel.fsm import Ev

_STEP = re.compile(r"^(assemble|oracle|witness)/([0-9]+)(?:/([0-9]+))?$")
_CLIP = 600


def _clip(v: Any) -> Any:
    if isinstance(v, str):
        return v if len(v) <= _CLIP else v[:_CLIP] + "…"
    if isinstance(v, list):
        return [_clip(x) for x in v[:12]]
    if isinstance(v, dict):
        return {str(k): _clip(x) for k, x in list(v.items())[:24]}
    return v


def _steps(conn: Conn, run_id: UUID) -> dict[tuple[str, int], Mapping[str, Any]]:
    """The latest finished retry of every assemble / oracle / witness step, keyed (phase, attempt)."""
    with conn.transaction():
        rows = conn.execute(
            "SELECT step_key, output_json FROM steps WHERE run_id = %s AND status = 'finished' "
            "AND step_key ~ '^(assemble/[0-9]+|oracle/[0-9]+/[0-9]+|witness/[0-9]+/[0-9]+)$' ORDER BY step_no",
            (run_id,)).fetchall()
    out: dict[tuple[str, int], Mapping[str, Any]] = {}
    for r in rows:
        m = _STEP.match(str(r["step_key"]))
        if m and isinstance(r["output_json"], Mapping):
            out[(m.group(1), int(m.group(2)))] = r["output_json"]
    return out


def _strikes(conn: Conn, run_id: UUID) -> dict[int, list[str]]:
    with conn.transaction():
        rows = conn.execute(
            "SELECT payload FROM events WHERE run_id = %s AND kind = 'fsm.transition' ORDER BY seq",
            (run_id,)).fetchall()
    out: dict[int, list[str]] = {}
    for r in rows:
        p = r["payload"]
        if not isinstance(p, Mapping) or "actions" not in p:
            continue
        n = int((p.get("ctx") or {}).get("patches") or 0)
        for a in p["actions"]:
            if a.get("kind") == "strike":
                out.setdefault(n, []).append(str(a.get("arg")))
    return out


def _assemble(out: Mapping[str, Any]) -> AttemptAssemble:
    br = out.get("blast_radius") or {}
    return AttemptAssemble(
        ok=bool(out.get("ok")),
        codes=sorted({str(e.get("code")) for e in out.get("rejects", [])} | {str(e.get("code"))
                                                                           for e in out.get("denied", [])}),
        quarantined=[str(q.get("preview", q)) if isinstance(q, Mapping) else str(q)
                     for q in out.get("quarantined", [])],
        out_of_scope=[str(p) for p in br.get("outOfScope", [])],
        changed=[str(c.get("path")) for c in br.get("changed", [])],
        post_tree=br.get("postTree"),
    )


def _pytest(out: Mapping[str, Any]) -> AttemptGate:
    ev = str(out.get("event"))
    p = out.get("payload") or {}
    nodes = str(p.get("nodes", "?"))
    if ev == Ev.ORACLE_GREEN.value:
        summary = f"pytest green ({nodes} nodes)"
    elif ev == Ev.ORACLE_TAMPER.value:
        summary = "runtime guard: tamper"
    else:
        summary = f"pytest red ({nodes} nodes ok)"
    keep = {k: p[k] for k in ("nodes", "failing", "guard_hits", "reasons", "duration_ms") if k in p}
    return AttemptGate(event=ev, summary=summary, detail=_clip(keep))


def _witness(out: Mapping[str, Any]) -> AttemptGate:
    ev = str(out.get("event"))
    p = out.get("payload") or {}
    if ev == Ev.WITNESS_GREEN.value:
        ctx = p.get("context") or {}
        dresses = ctx.get("dresses") or []
        summary = "Witness green" + (f", identical in {len(dresses)} contexts" if dresses else "")
    elif ev == Ev.WITNESS_RED.value:
        summary = f"Witness red: {p.get('reason', 'predicate false')}"
    else:
        summary = ev
    keep = {k: p[k] for k in ("reason", "failures", "smallest_failing", "context", "perturbation", "symbols",
                              "sequence") if k in p}
    return AttemptGate(event=ev, summary=summary, detail=_clip(keep))


def _outcome(a: AttemptAssemble | None, py: AttemptGate | None,
             wit: AttemptGate | None) -> tuple[Literal["pass", "fail", "pending"], str | None]:
    if a is not None and not a.ok:
        return "fail", "assemble"
    if py is not None and py.event == Ev.ORACLE_TAMPER.value:
        return "fail", "guard"
    if wit is not None:
        if wit.event == Ev.WITNESS_GREEN.value:
            return "pass", None
        if wit.event == Ev.WITNESS_RED.value:
            reason = str(wit.detail.get("reason", ""))
            return "fail", "context" if reason.startswith("context ") else (
                "metamorphic" if reason.startswith("metamorphic") else "witness")
        if wit.event == Ev.WITNESS_NA.value and py is not None and py.event == Ev.ORACLE_GREEN.value:
            return "pass", None
    if py is not None and py.event not in (Ev.ORACLE_GREEN.value,):
        return "fail", "oracle"
    return "pending", None


def build(conn: Conn, run_id: UUID) -> list[AttemptOut]:
    steps = _steps(conn, run_id)
    strikes = _strikes(conn, run_id)
    patches = {p.n: p for p in list_patches(conn, run_id)}
    ns = sorted({n for _, n in steps} | set(patches))
    out: list[AttemptOut] = []
    for n in ns:
        a = _assemble(steps[("assemble", n)]) if ("assemble", n) in steps else None
        py = _pytest(steps[("oracle", n)]) if ("oracle", n) in steps else None
        wit = _witness(steps[("witness", n)]) if ("witness", n) in steps else None
        outcome, failed = _outcome(a, py, wit)
        out.append(AttemptOut(n=n, diff=patches[n].diff if n in patches else None, assemble=a, pytest=py,
                              witness=wit, strikes=strikes.get(n, []), outcome=outcome, failed_gate=failed))
    return out
