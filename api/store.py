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
from api.models import (
    CertificateOut,
    ChainOut,
    EventOut,
    OracleTrap,
    PatchOut,
    Preview,
    Quarantined,
    RunDetail,
    RunSummary,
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
    "r.run_id, r.task_digest, r.state, r.strikes, r.ctx, r.created_at, "
    "coalesce((SELECT max(e.seq) FROM events e WHERE e.run_id = r.run_id), 0) AS updated_seq"
)


def _summary(row: Mapping[str, Any]) -> RunSummary:
    ctx: Mapping[str, Any] = row["ctx"]
    return RunSummary.model_validate({
        "run_id": str(row["run_id"]),
        "scenario": scenarios.scenario_for_digest(bytes(row["task_digest"])),
        "state": row["state"],
        "verdict": ctx.get("run_verdict"),
        "strikes": int(row["strikes"]),
        "attempts": int(ctx.get("attempts", 0)),
        "created_at": row["created_at"].isoformat(),
        "updated_seq": int(row["updated_seq"]),
    })


def list_runs(conn: Conn, limit: int) -> list[RunSummary]:
    with conn.transaction():
        rows = conn.execute(
            f"SELECT {_RUN_COLS} FROM runs r ORDER BY r.created_at DESC, r.run_id DESC LIMIT %s", (limit,)  # noqa: S608
        ).fetchall()
    return [_summary(r) for r in rows]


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
        gates = conn.execute(
            "SELECT payload FROM events WHERE run_id = %s AND kind = 'gate.result' "
            "AND payload->>'gate' IN ('oracle', 'witness') ORDER BY seq", (run_id,)).fetchall()
    base = _summary(row)
    return RunDetail(**base.model_dump(), ctx=dict(row["ctx"]), terminal=base.state in TERMINAL,
                     certificate_id=None if cert is None else bytes(cert["cert_id"]).hex(),
                     trap=trap_view([g["payload"] for g in gates]))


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


def list_patches(conn: Conn, run_id: UUID) -> list[PatchOut]:
    steps = _finished_steps(conn, run_id)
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
