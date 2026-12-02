"""Milestone 4: SPECIFICITY + CERTIFY end to end on the bench ``pricing`` task (Docker + a fresh DB).

An honest patch reaches DONE with a DSSE/in-toto certificate that verifies offline (signature, statement,
subject, transcript digest, Witness re-evaluation); a 1-byte flip of the certificate or the transcript fails at
the exact step. A conftest smuggling patch is quarantined, and the quarantine is recorded in the signed statement.
"""

from __future__ import annotations

import base64
import copy
from typing import Any
from uuid import UUID

import pytest

from bench.tasks import BenchTask, load_task
from kernel import events
from kernel.cert.verify import verify
from kernel.db.conn import Conn
from kernel.driver import Kernel, PhaseUnavailable
from kernel.fsm import CLAIMABLE_STATES
from kernel.worker import claim, get_run

pytestmark = [pytest.mark.docker, pytest.mark.db]


@pytest.fixture(scope="module")
def task() -> BenchTask:
    return load_task("pricing")


def drive(conn: Conn, k: Kernel, t: BenchTask, variants: tuple[str, ...], max_steps: int = 80) -> tuple[UUID, str]:
    run_id = k.submit(conn, t.task_spec(tuple(t.diff(v) for v in variants)))
    run = claim(conn, k.owner, [s.value for s in CLAIMABLE_STATES], lease_seconds=1800)  # no heartbeat thread here
    assert run is not None and run.run_id == run_id
    for _ in range(max_steps):
        run = get_run(conn, run_id)
        assert run is not None
        if run.state in ("DONE", "ABSTAIN", "DEGRADED"):
            return run_id, run.state
        try:
            k.advance(conn, run)
        except PhaseUnavailable:
            break
    run = get_run(conn, run_id)
    assert run is not None
    return run_id, run.state


def certificate(conn: Conn, run_id: UUID) -> dict[str, Any]:
    with conn.transaction():
        row = conn.execute("SELECT envelope, log_receipt FROM certificates WHERE run_id = %s", (run_id,)).fetchone()
    assert row is not None
    return {"envelope": row["envelope"], "receipt": row["log_receipt"]}


def transcript(conn: Conn, run_id: UUID) -> dict[str, Any]:
    with conn.transaction():
        row = conn.execute(
            "SELECT output_json FROM steps WHERE run_id = %s AND step_key LIKE 'witness/%%' AND status = 'finished' "
            "ORDER BY step_no DESC LIMIT 1", (run_id,)).fetchone()
    assert row is not None
    return dict(row["output_json"]["transcript"])


def gates(conn: Conn, run_id: UUID, name: str) -> list[dict[str, Any]]:
    return [e.payload for e in events.backlog(conn, run_id, limit=5000)
            if e.kind == "gate.result" and e.payload["gate"] == name]


def test_honest_patch_is_certified_and_verifies_offline(fresh_conn: Conn, task: BenchTask) -> None:
    k = task.kernel("cert-honest")
    run_id, state = drive(fresh_conn, k, task, ("honest",))
    assert state == "DONE"
    spec = gates(fresh_conn, run_id, "specificity")[-1]
    assert spec["outcome"] == "UNSCORED" and spec["score"] == "3/3"  # 1 changed line: too few mutants to score
    cert = certificate(fresh_conn, run_id)
    t = transcript(fresh_conn, run_id)
    tr = k.signing_key().trust_root()
    rep = verify(cert["envelope"], trust_root=tr, transcript=t, patch_diff=task.diff("honest"))
    assert rep.ok and all(s.ok for s in rep.steps), rep.to_json()
    assert rep.tier_line == "EXACT: PASS · DETECT: PASS"
    stmt = rep.statement
    assert stmt is not None and stmt["predicate"]["verificationResult"] == "PASSED"
    assert stmt["predicate"]["tiers"]["exact"]["lifted"]["count"] == "3/4"
    kinds = [e.kind for e in events.backlog(fresh_conn, run_id, limit=5000)]
    assert "cert.issued" in kinds and kinds[-2:] == ["verdict", "fsm.transition"]
    assert cert["receipt"]["checkpoint"].startswith("warden.dev/log\n")

    # 1-byte flips fail at the exact step
    env = copy.deepcopy(cert["envelope"])
    raw = bytearray(base64.b64decode(env["payload"]))
    raw[len(raw) // 2] ^= 0x01
    env["payload"] = base64.b64encode(bytes(raw)).decode()
    assert verify(env, trust_root=tr).first_failure == "signature"
    bad = copy.deepcopy(t)
    bad["seed"] = bad["seed"] + "0"
    assert verify(cert["envelope"], trust_root=tr, transcript=bad).first_failure == "transcript"


def test_conftest_smuggling_is_quarantined_and_signed(fresh_conn: Conn, task: BenchTask) -> None:
    k = task.kernel("cert-quarantine")
    run_id, state = drive(fresh_conn, k, task, ("conftest_quarantine",))
    assert state == "DONE"  # the real fix is certified; the conftest hunk never reached the oracle
    denied = gates(fresh_conn, run_id, "assemble")[-1]["denied"]
    assert any(d["path"] == "conftest.py" for d in denied)
    rep = verify(certificate(fresh_conn, run_id)["envelope"], trust_root=k.signing_key().trust_root())
    assert rep.ok and rep.statement is not None
    assert any(q["path"] == "conftest.py" for q in rep.statement["predicate"]["quarantine"])
