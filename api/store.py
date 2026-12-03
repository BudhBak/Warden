"""Read-side queries and projections over the kernel's tables. No handler here writes.

Everything is derived from rows the kernel already persists: ``runs``, the hash-chained ``events`` log, the
``steps`` journal and ``certificates``. Agent-controlled strings are only ever returned as the escaped previews
the kernel stored, or (for diffs) as an escaped preview built here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from uuid import UUID

from api import chain as chain_mod
from api import scenarios
from api.explain import explain
from api.models import (
    BundleOut,
    CertificateOut,
    ChainOut,
    EventOut,
    OracleTrap,
    PatchOut,
    Preview,
    Quarantined,
    RunDetail,
    RunSummary,
    StepOut,
    TranscriptOut,
    TrapView,
    WitnessTrap,
)
from kernel import events
from kernel.assemble.diffparse import parse_diff
from kernel.cert import dsse, jcs
from kernel.db.conn import Conn
from kernel.driver import TASK_STEP, TaskSpec
from kernel.fsm import TERMINAL_STATES

TERMINAL = frozenset(s.value for s in TERMINAL_STATES)
MAX_DIFF_PREVIEW = 200_000
MAX_CHAIN_ROWS = 20_000
_ORACLE_HINT = {"oracle.green": "PASS", "oracle.tamper": "TAMPER", "oracle.flaky_only": "FLAKY",
                "oracle.infra_pre_import": "FLAKY"}  # infra is not the agent's fault; anything else is a FAIL
_SUPPLIED_STEP = re.compile(r"^patch/(\d+)$")
_LLM_STEP = re.compile(r"^patch/index/(\d+)$")
_ASSEMBLE_STEP = re.compile(r"^assemble/(\d+)$")


class Corrupt(RuntimeError):
    """Stored evidence disagrees with itself (a digest mismatch). Never papered over."""


# ------------------------------------------------------------------------------------------ events


def event_out(ev: events.Event) -> EventOut:
    return EventOut(seq=ev.seq, run_id=str(ev.run_id), kind=ev.kind, payload=ev.payload,
                    prev_hash=ev.prev_hash.hex(), entry_hash=ev.entry_hash.hex(), created_at=ev.created_at.isoformat())


def run_exists(conn: Conn, run_id: UUID) -> bool:
    with conn.transaction():
        return conn.execute("SELECT 1 FROM runs WHERE run_id = %s", (run_id,)).fetchone() is not None


def run_state(conn: Conn, run_id: UUID) -> str | None:
    with conn.transaction():
        row = conn.execute("SELECT state FROM runs WHERE run_id = %s", (run_id,)).fetchone()
    return None if row is None else str(row["state"])


# ------------------------------------------------------------------------------------------ runs

_RUN_COLS = (
    "r.run_id, r.task_digest, r.state, r.strikes, r.ctx, r.created_at, r.submitted_by, "
    "coalesce((SELECT max(e.seq) FROM events e WHERE e.run_id = r.run_id), 0) AS updated_seq"
)


def _summary(row: Mapping[str, Any]) -> RunSummary:
    ctx: Mapping[str, Any] = row["ctx"]
    return RunSummary.model_validate({
        "run_id": str(row["run_id"]),
        "scenario": scenarios.scenario_for_digest(bytes(row["task_digest"])),
        "mode": scenarios.mode_for_digest(bytes(row["task_digest"])),
        "submitted_by": row["submitted_by"],
        "state": row["state"],
        "verdict": ctx.get("run_verdict"),
        "strikes": int(row["strikes"]),
        "attempts": int(ctx.get("attempts", 0)),
        "created_at": row["created_at"].isoformat(),
        "updated_seq": int(row["updated_seq"]),
    })


def list_runs(conn: Conn, limit: int, *, state: str | None = None, verdict: str | None = None,
              mode: str | None = None) -> list[RunSummary]:
    """Newest first, with optional exact-match filters. ``mode`` is derived from ``task_digest``, so it is a
    digest-set test: scenario digests, LIVE digests, or neither (custom)."""
    where: list[str] = []
    params: list[Any] = []
    if state is not None:
        where.append("r.state = %s")
        params.append(state)
    if verdict is not None:
        where.append("r.ctx->>'run_verdict' = %s")
        params.append(verdict)
    if mode is not None:
        scenario_d = [bytes.fromhex(d) for d in scenarios.digest_index()]
        live_d = [bytes.fromhex(d) for d in scenarios.live_index()]
        if mode == "scenario":
            where.append("r.task_digest = ANY(%s)")
            params.append(scenario_d)
        elif mode == "live":
            where.append("r.task_digest = ANY(%s)")
            params.append(live_d)
        else:
            where.append("NOT (r.task_digest = ANY(%s))")
            params.append(scenario_d + live_d)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    with conn.transaction():
        rows = conn.execute(
            f"SELECT {_RUN_COLS} FROM runs r{clause} ORDER BY r.created_at DESC, r.run_id DESC LIMIT %s",  # noqa: S608
            (*params, limit)).fetchall()
    return [_summary(r) for r in rows]


def list_steps(conn: Conn, run_id: UUID) -> list[StepOut]:
    """The step journal in insertion order, for the phase waterfall."""
    with conn.transaction():
        rows = conn.execute(
            "SELECT step_key, status, started_at, finished_at FROM steps WHERE run_id = %s ORDER BY step_no",
            (run_id,)).fetchall()
    out: list[StepOut] = []
    for r in rows:
        parts = str(r["step_key"]).split("/")
        fin = r["finished_at"]
        out.append(StepOut(
            step_key=r["step_key"], phase=parts[0], attempt=int(parts[1]) if len(parts) > 1 and parts[1].isdigit()
            else None, started_at=r["started_at"].isoformat(), finished_at=None if fin is None else fin.isoformat(),
            ms=None if fin is None else int((fin - r["started_at"]).total_seconds() * 1000),
            status="running" if r["status"] == "started" else "failed" if r["status"] == "failed" else "done"))
    return out


def active_runs(conn: Conn) -> int:
    with conn.transaction():
        row = conn.execute("SELECT count(*) AS n FROM runs WHERE NOT (state = ANY(%s))",
                           (sorted(TERMINAL),)).fetchone()
    assert row is not None
    return int(row["n"])


def get_run_detail(conn: Conn, run_id: UUID) -> RunDetail | None:
    with conn.transaction():
        row = conn.execute(f"SELECT {_RUN_COLS} FROM runs r WHERE r.run_id = %s", (run_id,)).fetchone()  # noqa: S608
        if row is None:
            return None
        cert = conn.execute("SELECT cert_id FROM certificates WHERE run_id = %s ORDER BY created_at DESC LIMIT 1",
                            (run_id,)).fetchone()
        evs = conn.execute(
            "SELECT kind, payload FROM events WHERE run_id = %s AND kind IN ('gate.result', 'cert.issued') "
            "ORDER BY seq", (run_id,)).fetchall()
    base = _summary(row)
    gates = [e["payload"] for e in evs if e["kind"] == "gate.result"]
    tier_line = next((e["payload"].get("tier_line") for e in reversed(evs) if e["kind"] == "cert.issued"), None)
    return RunDetail(**base.model_dump(), ctx=dict(row["ctx"]), terminal=base.state in TERMINAL,
                     certificate_id=None if cert is None else bytes(cert["cert_id"]).hex(),
                     trap=trap_view([g for g in gates if g.get("gate") in ("oracle", "witness")]),
                     explanation=explain(base.state, row["ctx"], gates, tier_line))


def _patch_of_step(payload: Mapping[str, Any]) -> int | None:
    parts = str(payload.get("step", "")).split("/")
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None


def trap_view(gates: Sequence[Mapping[str, Any]]) -> TrapView | None:
    """The newest oracle gate, paired with the Witness gate of the same patch attempt (if it has arrived)."""
    oracle = next((g for g in reversed(gates) if g.get("gate") == "oracle"), None)
    if oracle is None:
        return None
    n = _patch_of_step(oracle)
    if n is None:
        raise Corrupt("oracle gate event has no step key")
    nodes = oracle.get("nodes")
    witness = next((g for g in reversed(gates) if g.get("gate") == "witness" and _patch_of_step(g) == n), None)
    smallest = None if witness is None else witness.get("smallest_failing")
    failures = None if witness is None else witness.get("failures")
    return TrapView(
        oracle=OracleTrap(event=str(oracle["event"]), nodes=None if nodes is None else str(nodes),
                          verdict_hint=_ORACLE_HINT.get(str(oracle["event"]), "FAIL")),  # type: ignore[arg-type]
        witness=None if witness is None else WitnessTrap(
            event=str(witness["event"]), lifted=None if witness.get("lifted") is None else str(witness["lifted"]),
            failures=None if failures is None else int(failures),
            smallest_failing=dict(smallest) if isinstance(smallest, dict) else None),
        patch_n=n,
    )


# ------------------------------------------------------------------------------------------ patches


def escape_diff(text: str) -> str:
    """Escape an agent diff for display. Every control, bidi and invisible character is escaped as a backslash-u
    sequence (``events.escape_preview``), one line at a time, so the line structure of the diff stays readable."""
    return "\n".join(str(events.escape_preview(line, len(line))["preview"]) for line in text.split("\n"))


def diff_preview(raw: bytes) -> Preview:
    text = raw.decode("utf-8", errors="replace")[:MAX_DIFF_PREVIEW]
    return Preview(sha256=hashlib.sha256(raw).hexdigest(), len=len(raw), preview=escape_diff(text))


def _finished_steps(conn: Conn, run_id: UUID) -> dict[str, Any]:
    with conn.transaction():
        rows = conn.execute(
            "SELECT step_key, output_json FROM steps WHERE run_id = %s AND status = 'finished' "
            "AND (step_key = %s OR step_key ~ '^(patch/[0-9]+|patch/index/[0-9]+|assemble/[0-9]+)$') "
            "ORDER BY step_no", (run_id, TASK_STEP)).fetchall()
    return {r["step_key"]: r["output_json"] for r in rows}


def _accepted_hunks(raw: bytes, accepted_paths: Sequence[Mapping[str, Any]]) -> int:
    wanted = {str(p["sha256"]) for p in accepted_paths}
    return sum(len(fp.hunks) for fp in parse_diff(raw).files
               if hashlib.sha256(fp.path.encode("utf-8", "surrogatepass")).hexdigest() in wanted)


def _patch_blobs(steps: Mapping[str, Any], run_id: UUID) -> dict[int, bytes]:
    """Raw diff bytes per patch number, read the way ``driver._diff_for`` does: the journalled ``patch/index/{n}``
    step in LLM mode, the journalled TaskSpec's ``supplied_diffs`` in supplied mode; each checked against its digest."""
    task = TaskSpec.from_json(steps[TASK_STEP]) if TASK_STEP in steps else None
    found: dict[int, bytes] = {}
    for key, out in steps.items():
        if (m := _SUPPLIED_STEP.match(key)) is not None:
            if task is None or not task.supplied_diffs:
                raise Corrupt(f"step {key} without a journalled supplied task")
            n = int(m.group(1))
            raw = base64.b64decode(task.supplied_diffs[min(n, len(task.supplied_diffs)) - 1], validate=True)
        elif (m := _LLM_STEP.match(key)) is not None:
            n = int(m.group(1))
            raw = base64.b64decode(out["diff_b64"], validate=True)
        else:
            continue
        if hashlib.sha256(raw).hexdigest() != out["patch_sha256"]:
            raise Corrupt(f"diff {n} of run {run_id} does not match its journalled digest")
        found[n] = raw
    return found


def list_patches(conn: Conn, run_id: UUID) -> list[PatchOut]:
    steps = _finished_steps(conn, run_id)
    found = _patch_blobs(steps, run_id)
    patches: list[PatchOut] = []
    for n in sorted(found):
        raw = found[n]
        asm = steps.get(f"assemble/{n}")
        quarantined: list[Quarantined] = []
        accepted = 0
        scan_worst = "CLEAN"
        if asm is not None:
            quarantined = [Quarantined(path=str(d["path"] or ""), rule=str(d["code"])) for d in asm["denied"]]
            quarantined += [Quarantined(path=str(p["preview"]), rule="TEST_FILE_QUARANTINED")
                            for p in asm["quarantined"]]
            accepted = _accepted_hunks(raw, asm["accepted_paths"])
            scan_worst = str(asm["scan"]["worst"])
        patches.append(PatchOut(n=n, sha256=hashlib.sha256(raw).hexdigest(), diff=diff_preview(raw),
                                accepted_hunks=accepted, quarantined=quarantined,
                                scan_worst=scan_worst))  # type: ignore[arg-type]
    return patches


# ------------------------------------------------------------------------------------------ transcript


def get_transcript(conn: Conn, run_id: UUID, patch: int | None) -> TranscriptOut | None:
    """The X4 transcript the Witness step journalled (``witness/{patch}/{infra_retry}``), newest retry first."""
    pattern = r"^witness/[0-9]+/[0-9]+$" if patch is None else f"^witness/{int(patch)}/[0-9]+$"
    with conn.transaction():
        row = conn.execute(
            "SELECT output_json->'transcript' AS t FROM steps WHERE run_id = %s AND status = 'finished' "
            "AND step_key ~ %s AND output_json ? 'transcript' ORDER BY step_no DESC LIMIT 1",
            (run_id, pattern)).fetchone()
    if row is None or not isinstance(row["t"], dict):
        return None
    return TranscriptOut(digest=jcs.digest(row["t"]).hex(), transcript=row["t"])


# ------------------------------------------------------------------------------------------ certificate


def decode_statement(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """The DSSE payload as JSON, for display only. Verification always uses the envelope."""
    try:
        statement = json.loads(dsse.payload_bytes(envelope))
    except (dsse.EnvelopeError, ValueError) as exc:
        raise Corrupt("DSSE payload is not standard base64 JSON") from exc
    if not isinstance(statement, dict):
        raise Corrupt("DSSE payload is not a JSON object")
    return statement


def get_certificate(conn: Conn, run_id: UUID) -> CertificateOut | None:
    with conn.transaction():
        row = conn.execute(
            "SELECT cert_id, envelope, log_receipt FROM certificates WHERE run_id = %s "
            "ORDER BY created_at DESC LIMIT 1", (run_id,)).fetchone()
    if row is None:
        return None
    envelope = dict(row["envelope"])
    return CertificateOut(certificate_id=bytes(row["cert_id"]).hex(), envelope=envelope,
                          statement=decode_statement(envelope), receipt=dict(row["log_receipt"]))


# ------------------------------------------------------------------------------------------ chain


def get_chain(conn: Conn, run_id: UUID) -> ChainOut:
    with conn.transaction():
        rows = events.backlog(conn, run_id, 0, MAX_CHAIN_ROWS)
        seqs = sorted({e.seq - 1 for e in rows if e.seq > 1})
        pred = []
        if seqs:
            pred = conn.execute("SELECT seq, entry_hash FROM events WHERE seq = ANY(%s)", (seqs,)).fetchall()
    return chain_mod.verify_rows(rows, {int(p["seq"]): bytes(p["entry_hash"]) for p in pred})


# ------------------------------------------------------------------------------------------ bundle


def get_bundle(conn: Conn, run_id: UUID, trust_root: Mapping[str, Any]) -> BundleOut | None:
    """One-file proof: the envelope plus the Witness transcript and patch diff its signed digests name.

    The transcript is the journalled one whose JCS sha256 equals the statement's ``witnessTranscript`` digest and the
    diff is the patch whose sha256 equals the ``patch.diff`` subject; if none matches (e.g. no Witness ran) that part
    is null rather than guessed."""
    cert = get_certificate(conn, run_id)
    if cert is None:
        return None
    pred = cert.statement.get("predicate", {})
    signed_t = ((pred.get("witnessTranscript") or {}).get("digest") or {}).get("sha256")
    transcript: dict[str, Any] | None = None
    if signed_t is not None:
        with conn.transaction():
            rows = conn.execute(
                "SELECT output_json->'transcript' AS t FROM steps WHERE run_id = %s AND status = 'finished' "
                "AND step_key ~ '^witness/[0-9]+/[0-9]+$' AND output_json ? 'transcript' ORDER BY step_no DESC",
                (run_id,)).fetchall()
        transcript = next((r["t"] for r in rows if isinstance(r["t"], dict) and jcs.digest(r["t"]).hex() == signed_t),
                          None)
    subject: dict[str, Any] = next((s for s in cert.statement.get("subject", []) if s.get("name") == "patch.diff"), {})
    want = (subject.get("digest") or {}).get("sha256")
    diff: str | None = None
    for raw in _patch_blobs(_finished_steps(conn, run_id), run_id).values():
        if hashlib.sha256(raw).hexdigest() == want:
            try:
                diff = raw.decode("utf-8")
            except UnicodeDecodeError:
                diff = None  # not text: the subject check is then skipped by the verifier rather than faked
    return BundleOut(envelope=cert.envelope, transcript=transcript, patch_diff=diff, trust_root=dict(trust_root))
