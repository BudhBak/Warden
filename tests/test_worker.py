"""Worker leasing: SKIP LOCKED claims, expiry takeover, heartbeat loss, the poll loop."""

from __future__ import annotations

import threading
import time
import uuid

import pytest

from kernel.cert.jcs import JCSError
from kernel.db.conn import Conn, connect
from kernel.journal import Journal
from kernel.worker import (
    RunRow,
    Worker,
    claim,
    create_run,
    get_run,
    heartbeat,
    release,
    update_run_state,
)
from tests.conftest import WardenDB

pytestmark = pytest.mark.db


def _state() -> str:
    return f"TEST_{uuid.uuid4().hex[:10]}"  # isolates each test from runs made by other tests


def _new_run(c: Conn, state: str) -> uuid.UUID:
    return create_run(
        c,
        repo_url="https://example.invalid/r.git",
        base_commit="a" * 40,
        task_digest=b"t" * 32,
        policy_digest=b"p" * 32,
        chaos_seed=7,
        state=state,
    )


def test_create_and_claim_sets_lease(app_conn: Conn) -> None:
    st = _state()
    rid = _new_run(app_conn, st)
    run = claim(app_conn, "w1", [st])
    assert run is not None and run.run_id == rid
    assert run.lease_owner == "w1" and run.lease_until is not None and run.chaos_seed == 7
    assert claim(app_conn, "w2", [st]) is None  # leased
    assert claim(app_conn, "w2", []) is None
    release(app_conn, rid, "w2")  # not the owner: no-op
    assert claim(app_conn, "w2", [st]) is None
    release(app_conn, rid, "w1")
    again = claim(app_conn, "w2", [st])
    assert again is not None and again.lease_owner == "w2"


def test_two_owners_racing_never_claim_the_same_run(warden_db: WardenDB, app_conn: Conn) -> None:
    st = _state()
    ids = {_new_run(app_conn, st) for _ in range(40)}
    claimed: dict[str, list[uuid.UUID]] = {"A": [], "B": []}
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def racer(owner: str) -> None:
        try:
            with connect(warden_db.app_dsn, autocommit=True) as c:
                barrier.wait()
                while (run := claim(c, owner, [st])) is not None:
                    claimed[owner].append(run.run_id)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=racer, args=(o,)) for o in claimed]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    a, b = set(claimed["A"]), set(claimed["B"])
    assert len(a) == len(claimed["A"]) and len(b) == len(claimed["B"])
    assert a.isdisjoint(b)
    assert a | b == ids


def test_expired_lease_is_taken_over_and_old_heartbeat_fails(app_conn: Conn) -> None:
    st = _state()
    rid = _new_run(app_conn, st)
    assert claim(app_conn, "old", [st], lease_seconds=30) is not None
    assert heartbeat(app_conn, rid, "old") is True
    assert claim(app_conn, "new", [st]) is None
    app_conn.execute("UPDATE runs SET lease_until = now() - interval '1 second' WHERE run_id = %s", (rid,))
    taken = claim(app_conn, "new", [st])
    assert taken is not None and taken.run_id == rid and taken.lease_owner == "new"
    assert heartbeat(app_conn, rid, "old") is False
    assert heartbeat(app_conn, rid, "new") is True
    release(app_conn, rid, "old")  # no-op for a non-owner
    row = get_run(app_conn, rid)
    assert row is not None and row.lease_owner == "new"


def test_real_lease_expiry(app_conn: Conn) -> None:
    st = _state()
    rid = _new_run(app_conn, st)
    assert claim(app_conn, "slow", [st], lease_seconds=0.5) is not None
    time.sleep(0.8)
    assert heartbeat(app_conn, rid, "slow") is False  # expired: lost even before a takeover
    assert claim(app_conn, "fast", [st]) is not None


def test_worker_run_once_advances_a_run_through_the_journal(warden_db: WardenDB, app_conn: Conn) -> None:
    st = _state()
    rid = _new_run(app_conn, st)
    path = {st: "BASELINE", "BASELINE": "PATCH", "PATCH": "DONE"}
    seen: list[str] = []

    def advance(c: Conn, run: RunRow) -> bool:
        assert run.lease_owner == "worker-1"
        seen.append(run.state)
        if run.state == "DONE":
            return False
        nxt = Journal(c, run.run_id).run_step(f"fsm/{run.state}", {"from": run.state}, lambda: path[run.state])
        c.execute("UPDATE runs SET state = %s WHERE run_id = %s", (nxt, run.run_id))
        return True

    w = Worker(warden_db.app_dsn, "worker-1", [st, "BASELINE", "PATCH", "DONE"], advance, lease_seconds=30)
    try:
        assert w.run_once() is True
    finally:
        w._close()
    assert seen == [st, "BASELINE", "PATCH", "DONE"]
    row = get_run(app_conn, rid)
    assert row is not None and row.state == "DONE" and row.lease_owner is None


def test_worker_stops_advancing_when_the_lease_is_lost(warden_db: WardenDB, admin_conn: Conn) -> None:
    st = _state()
    with connect(warden_db.app_dsn, autocommit=True) as c:
        rid = _new_run(c, st)
    calls: list[int] = []

    def advance(c: Conn, run: RunRow) -> bool:
        calls.append(1)
        admin_conn.execute("UPDATE runs SET lease_owner = 'thief' WHERE run_id = %s", (rid,))
        time.sleep(1.0)  # > lease/3: the heartbeat thread observes the loss
        return True

    w = Worker(warden_db.app_dsn, "victim", [st], advance, lease_seconds=1.5)
    try:
        assert w.run_once() is True
    finally:
        w._close()
    assert calls == [1]
    row = admin_conn.execute("SELECT lease_owner FROM runs WHERE run_id = %s", (rid,)).fetchone()
    assert row == {"lease_owner": "thief"}  # the loser did not release someone else's lease


def test_heartbeat_thread_keeps_a_long_step_leased(warden_db: WardenDB, app_conn: Conn) -> None:
    st = _state()
    rid = _new_run(app_conn, st)
    calls: list[int] = []

    def advance(c: Conn, run: RunRow) -> bool:
        calls.append(1)
        if len(calls) == 1:
            time.sleep(2.0)  # 2x the lease: survives only because the heartbeat renews it
            return True
        return False

    w = Worker(warden_db.app_dsn, "steady", [st], advance, lease_seconds=1.0)
    try:
        assert w.run_once() is True
    finally:
        w._close()
    assert calls == [1, 1]
    row = get_run(app_conn, rid)
    assert row is not None and row.lease_owner is None


def test_worker_poll_loop_and_stop(warden_db: WardenDB, app_conn: Conn) -> None:
    st = _state()
    ids = [_new_run(app_conn, st) for _ in range(3)]
    done: list[uuid.UUID] = []

    def advance(c: Conn, run: RunRow) -> bool:
        c.execute("UPDATE runs SET state = 'FINISHED_' || %s WHERE run_id = %s", (st, run.run_id))
        done.append(run.run_id)
        return False

    w = Worker(warden_db.app_dsn, "looper", [st], advance, poll_interval=0.05)
    t = threading.Thread(target=w.run)
    t.start()
    deadline = time.monotonic() + 10
    while len(done) < 3 and time.monotonic() < deadline:
        time.sleep(0.05)
    w.stop()
    t.join(timeout=10)
    assert not t.is_alive()
    assert sorted(done) == sorted(ids)


def test_worker_validates_arguments(warden_db: WardenDB) -> None:
    with pytest.raises(ValueError):
        Worker(warden_db.app_dsn, "", ["X"], lambda c, r: False)
    with pytest.raises(ValueError):
        Worker(warden_db.app_dsn, "w", ["X"], lambda c, r: False, lease_seconds=0)


def _ctx(state: str, strikes: int = 0, resamples: int = 0) -> dict[str, object]:
    return {
        "state": state,
        "strikes": strikes,
        "resamples": resamples,
        "infra_retries": 0,
        "forger_attempts": 1,
        "witness": "enabled",
        "human_override": False,
        "digest_worst": None,
        "run_verdict": None,
        "reason": None,
    }


def test_new_runs_have_empty_ctx_and_no_patch_digest(app_conn: Conn) -> None:
    rid = _new_run(app_conn, _state())
    row = get_run(app_conn, rid)
    assert row is not None and row.ctx == {} and row.patch_digest is None


def test_update_run_state_requires_a_live_lease(app_conn: Conn) -> None:
    st = _state()
    rid = _new_run(app_conn, st)
    assert update_run_state(app_conn, rid, "w", _ctx("PATCH"), "PATCH", 0, 0) is False  # no lease
    assert claim(app_conn, "w", [st]) is not None

    digest = bytes([0xAB]) * 32
    assert update_run_state(app_conn, rid, "w", _ctx("PATCH", 1, 0), "PATCH", 1, 0, patch_digest=digest)
    row = get_run(app_conn, rid)
    assert row is not None
    assert (row.state, row.strikes, row.resamples, row.patch_digest) == ("PATCH", 1, 0, digest)
    assert row.ctx == _ctx("PATCH", 1, 0)

    # patch_digest=None keeps the stored digest; claim() returns ctx too.
    assert update_run_state(app_conn, rid, "w", _ctx("ASSEMBLE", 1, 0), "ASSEMBLE", 1, 0)
    row = get_run(app_conn, rid)
    assert row is not None and row.state == "ASSEMBLE" and row.patch_digest == digest

    assert update_run_state(app_conn, rid, "intruder", _ctx("DONE"), "DONE", 0, 0) is False
    app_conn.execute("UPDATE runs SET lease_until = now() - interval '1 second' WHERE run_id = %s", (rid,))
    assert update_run_state(app_conn, rid, "w", _ctx("DONE", 1, 0), "DONE", 1, 0) is False  # expired
    taken = claim(app_conn, "w2", [st, "ASSEMBLE"])
    assert taken is not None and taken.run_id == rid and taken.ctx == _ctx("ASSEMBLE", 1, 0)
    assert update_run_state(app_conn, rid, "w", _ctx("DONE", 1, 0), "DONE", 1, 0) is False  # taken over
    row = get_run(app_conn, rid)
    assert row is not None and row.state == "ASSEMBLE"


def test_update_run_state_validates_ctx(app_conn: Conn) -> None:
    st = _state()
    rid = _new_run(app_conn, st)
    assert claim(app_conn, "w", [st]) is not None
    with pytest.raises(ValueError):
        update_run_state(app_conn, rid, "w", _ctx("PATCH"), "REPAIR", 0, 0)  # state mismatch
    with pytest.raises(ValueError):
        update_run_state(app_conn, rid, "w", _ctx("PATCH", strikes=2), "PATCH", 1, 0)
    with pytest.raises(JCSError):
        update_run_state(app_conn, rid, "w", {**_ctx("PATCH"), "score": 0.5}, "PATCH", 0, 0)
    row = get_run(app_conn, rid)
    assert row is not None and row.state == st and row.ctx == {}
