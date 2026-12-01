"""Journal: at-least-once execution, exactly-once application, replay, forks."""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from kernel import events
from kernel.db.conn import Conn, connect
from kernel.journal import Journal, JournalError, NondeterminismError, fork_from
from tests.conftest import WardenDB

pytestmark = pytest.mark.db


class Counter:
    def __init__(self, value: Any) -> None:
        self.calls = 0
        self.value = value

    def __call__(self) -> Any:
        self.calls += 1
        return self.value


class Crash(BaseException):
    """Stands in for the process dying mid-step (not an Exception, so the journal can't catch it)."""


def _step(c: Conn, run_id: uuid.UUID, key: str) -> dict[str, Any]:
    row = c.execute(
        "SELECT status, attempt, output_json, input_hash FROM steps WHERE run_id = %s AND step_key = %s",
        (run_id, key),
    ).fetchone()
    assert row is not None
    return dict(row)


def _step_events(c: Conn, run_id: uuid.UUID, key: str) -> list[tuple[str, dict[str, Any]]]:
    return [(e.kind, e.payload) for e in events.backlog(c, run_id) if e.payload.get("step_key") == key]


def test_exactly_once_and_replay_returns_stored_value(app_conn: Conn, run_id: uuid.UUID) -> None:
    fn = Counter({"diff": "x", "n": [1, 2]})
    j = Journal(app_conn, run_id)
    first = j.run_step("patch/llm/1", {"prompt": "p"}, fn)
    second = j.run_step("patch/llm/1", {"prompt": "p"}, fn)
    third = Journal(app_conn, run_id).run_step("patch/llm/1", {"prompt": "p"}, Counter("other"))
    assert fn.calls == 1
    assert first == second == third == {"diff": "x", "n": [1, 2]}
    row = _step(app_conn, run_id, "patch/llm/1")
    assert row["status"] == "finished" and row["attempt"] == 1
    kinds = [k for k, _ in _step_events(app_conn, run_id, "patch/llm/1")]
    assert kinds == ["step.started", "step.finished"]


def test_null_output_is_journalled_as_finished(app_conn: Conn, run_id: uuid.UUID) -> None:
    fn = Counter(None)
    j = Journal(app_conn, run_id)
    assert j.run_step("noop", {}, fn) is None
    assert j.run_step("noop", {}, fn) is None
    assert fn.calls == 1


def test_nondeterminism_is_detected(app_conn: Conn, run_id: uuid.UUID) -> None:
    j = Journal(app_conn, run_id)
    j.run_step("witness/relay/1", {"batch": [1, 2]}, Counter(True))
    fn = Counter(True)
    with pytest.raises(NondeterminismError):
        j.run_step("witness/relay/1", {"batch": [2, 1]}, fn)
    assert fn.calls == 0
    assert _step(app_conn, run_id, "witness/relay/1")["status"] == "finished"


def test_crash_mid_step_is_reexecuted(app_conn: Conn, run_id: uuid.UUID) -> None:
    def dies() -> Any:
        raise Crash

    with pytest.raises(Crash):
        Journal(app_conn, run_id).run_step("oracle/run/1", {"t": 1}, dies)
    row = _step(app_conn, run_id, "oracle/run/1")
    assert row["status"] == "started" and row["attempt"] == 1

    fn = Counter({"passed": 3})
    assert Journal(app_conn, run_id).run_step("oracle/run/1", {"t": 1}, fn) == {"passed": 3}
    assert fn.calls == 1
    row = _step(app_conn, run_id, "oracle/run/1")
    assert row["status"] == "finished" and row["attempt"] == 2
    evs = _step_events(app_conn, run_id, "oracle/run/1")
    assert [k for k, _ in evs] == ["step.started", "step.started", "step.finished"]
    assert evs[1][1]["resumed_from"] == "started"


def test_failed_step_is_marked_and_retried(app_conn: Conn, run_id: uuid.UUID) -> None:
    def boom() -> Any:
        raise ValueError("bad ‮ thing\n")

    j = Journal(app_conn, run_id)
    with pytest.raises(ValueError):
        j.run_step("assemble/1", {"d": "x"}, boom)
    row = _step(app_conn, run_id, "assemble/1")
    assert row["status"] == "failed" and row["attempt"] == 2
    kind, payload = _step_events(app_conn, run_id, "assemble/1")[-1]
    assert kind == "step.finished" and payload["status"] == "failed"
    assert payload["error_type"] == "ValueError"
    assert "‮" not in payload["error"]["preview"]

    fn = Counter("tree-digest")
    assert j.run_step("assemble/1", {"d": "x"}, fn) == "tree-digest"
    assert j.run_step("assemble/1", {"d": "x"}, fn) == "tree-digest"
    assert fn.calls == 1
    row = _step(app_conn, run_id, "assemble/1")
    assert row["status"] == "finished" and row["attempt"] == 2


def test_non_json_result_fails_the_step(app_conn: Conn, run_id: uuid.UUID) -> None:
    from kernel.cert.jcs import JCSError

    with pytest.raises(JCSError):
        Journal(app_conn, run_id).run_step("bad/out", {}, lambda: {"score": 0.5})
    assert _step(app_conn, run_id, "bad/out")["status"] == "failed"


def test_result_is_applied_exactly_once_when_two_executors_race(
    warden_db: WardenDB, app_conn: Conn, run_id: uuid.UUID
) -> None:
    """While executor A runs fn, executor B (another connection) re-executes and finishes first.
    A's later result must not overwrite B's: A gets B's stored result back."""

    def a_fn() -> Any:
        with connect(warden_db.app_dsn, autocommit=True) as other:
            got = Journal(other, run_id).run_step("race/1", {"q": 1}, lambda: "from-B")
            assert got == "from-B"
        return "from-A"

    assert Journal(app_conn, run_id).run_step("race/1", {"q": 1}, a_fn) == "from-B"
    assert _step(app_conn, run_id, "race/1")["output_json"] == "from-B"
    finished = [p for k, p in _step_events(app_conn, run_id, "race/1") if k == "step.finished"]
    assert len(finished) == 1


def test_journal_refuses_a_connection_inside_a_transaction(warden_db: WardenDB, run_id: uuid.UUID) -> None:
    with connect(warden_db.app_dsn) as c:  # non-autocommit
        c.execute("SELECT 1")
        with pytest.raises(JournalError):
            Journal(c, run_id).run_step("x", {}, Counter(1))
        c.rollback()
        assert Journal(c, run_id).run_step("x", {}, Counter(1)) == 1  # idle non-autocommit works


def test_recovery_point(app_conn: Conn, run_id: uuid.UUID) -> None:
    j = Journal(app_conn, run_id)
    assert j.recovery_point("multi/1") is None
    seen: list[str | None] = []

    def phased() -> Any:
        seen.append(j.recovery_point("multi/1"))
        j.set_recovery_point("multi/1", "uploaded")
        raise Crash

    with pytest.raises(Crash):
        j.run_step("multi/1", {}, phased)
    assert j.recovery_point("multi/1") == "uploaded"

    def resume() -> Any:
        seen.append(j.recovery_point("multi/1"))
        return "done"

    assert j.run_step("multi/1", {}, resume) == "done"
    assert seen == [None, "uploaded"]
    with pytest.raises(JournalError):
        j.set_recovery_point("multi/1", "again")  # finished steps are immutable
    with pytest.raises(JournalError):
        j.set_recovery_point("missing", "x")


def test_fork_from_copies_finished_steps_up_to_n(app_conn: Conn, run_id: uuid.UUID) -> None:
    j = Journal(app_conn, run_id)
    for k in ("s1", "s2", "s3"):
        j.run_step(k, {"k": k}, Counter(f"out-{k}"))
    with pytest.raises(Crash):
        j.run_step("s4", {}, lambda: (_ for _ in ()).throw(Crash()))

    new_run = fork_from(app_conn, run_id, "s2")
    assert new_run != run_id
    fork_row = app_conn.execute(
        "SELECT state, strikes, lease_owner, repo_url FROM runs WHERE run_id = %s", (new_run,)
    ).fetchone()
    assert fork_row == {
        "state": "INTAKE",
        "strikes": 0,
        "lease_owner": None,
        "repo_url": "https://example.invalid/repo.git",
    }
    keys = [
        r["step_key"]
        for r in app_conn.execute(
            "SELECT step_key FROM steps WHERE run_id = %s ORDER BY step_no", (new_run,)
        ).fetchall()
    ]
    assert keys == ["s1", "s2"]

    jf = Journal(app_conn, new_run)
    replayed = [Counter("fresh-s1"), Counter("fresh-s2"), Counter("fresh-s3")]
    assert jf.run_step("s1", {"k": "s1"}, replayed[0]) == "out-s1"
    assert jf.run_step("s2", {"k": "s2"}, replayed[1]) == "out-s2"
    assert jf.run_step("s3", {"k": "s3"}, replayed[2]) == "fresh-s3"
    assert [c.calls for c in replayed] == [0, 0, 1]
    # The original run is untouched.
    assert j.run_step("s3", {"k": "s3"}, Counter("zzz")) == "out-s3"
    fork_events = events.backlog(app_conn, new_run)
    assert fork_events[0].kind == "fsm.transition" and fork_events[0].payload["copied_steps"] == 2

    with pytest.raises(JournalError):
        fork_from(app_conn, run_id, "s4")  # not finished
    with pytest.raises(JournalError):
        fork_from(app_conn, run_id, "nope")
