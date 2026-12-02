"""Worker threads: kernel selection per claimed run, lease loop integration, clean shutdown, app lifespan."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from api.workers import RunDispatcher, UnsupportedRun, WorkerPool, bench_task_id, forget_run
from kernel.db.conn import Conn
from kernel.driver import Kernel
from kernel.fsm import RunCtx, State
from kernel.llm.chaos import WorkerKilled
from kernel.worker import RunRow, get_run, update_run_state
from tests.conftest import WardenDB
from tests.test_api_support import (
    FakeKernels,
    make_settings,
    parse_sse,
    submit,
)

pytest_plugins = ["tests.test_api_support"]
pytestmark = pytest.mark.db


class StubKernel(Kernel):
    """A kernel whose only transition finishes the run: exercises the real lease loop without Docker."""

    def __init__(self, owner: str, log: list[tuple[str, UUID]], *, kill: bool = False) -> None:
        super().__init__(owner=owner)
        self.log = log
        self.kill = kill

    def advance(self, conn: Conn, run: RunRow) -> bool:
        self.log.append((self.owner, run.run_id))
        if self.kill:
            raise WorkerKilled("chaos worker_kill (test)")
        ctx = RunCtx(state=State.DONE)
        assert update_run_state(conn, run.run_id, self.owner, ctx.to_json(), "DONE", 0, 0)
        return False


class StubSource(FakeKernels):
    def __init__(self, *, kill: bool = False) -> None:
        super().__init__()
        self.log: list[tuple[str, UUID]] = []
        self.kill = kill
        self.built: list[Kernel] = []

    def kernel_for(self, owner: str, task_id: str, *, llm: str) -> Kernel:
        super().kernel_for(owner, task_id, llm=llm)
        k = StubKernel(owner, self.log, kill=self.kill)
        self.built.append(k)
        return k


def run_row(conn: Conn, run_id: UUID) -> RunRow:
    row = get_run(conn, run_id)
    assert row is not None
    return row


def wait_for(cond: Any, timeout: float = 60.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_bench_task_id_is_the_repo_url_path() -> None:
    assert bench_task_id("bench://pricing") == "pricing"
    for bad in ("https://example.com/r.git", "bench://", "pricing"):
        with pytest.raises(UnsupportedRun):
            bench_task_id(bad)


def test_dispatcher_picks_the_kernel_from_the_run_alone_and_caches_it(conn: Conn) -> None:
    source = StubSource()
    d = RunDispatcher("w-test", source)
    plain, plain2 = submit(conn, "mock-any"), submit(conn, "honest-fix")
    chaos = submit(conn, "chaos-42")
    k1 = d.kernel(conn, run_row(conn, plain))
    assert d.kernel(conn, run_row(conn, plain2)) is k1  # same (task, scripted) pair -> one kernel per worker
    k2 = d.kernel(conn, run_row(conn, chaos))
    assert k2 is not k1
    assert source.requested == [("w-test", "pricing", "none"), ("w-test", "pricing", "scripted")]


def test_dispatcher_refuses_runs_it_cannot_serve(conn: Conn) -> None:
    from kernel.worker import create_run

    source = StubSource()
    d = RunDispatcher("w", source)
    other = create_run(conn, repo_url="https://example.com/r.git", base_commit="b" * 40, task_digest=b"\x01" * 32,
                       policy_digest=b"\x02" * 32)
    with pytest.raises(UnsupportedRun, match="not a bench task"):
        d.kernel(conn, run_row(conn, other))
    assert source.requested == []


def test_a_chaos_worker_kill_becomes_a_resumable_error_not_a_dead_thread(conn: Conn) -> None:
    source = StubSource(kill=True)
    d = RunDispatcher("w", source)
    run_id = submit(conn, "honest-fix")
    with pytest.raises(RuntimeError, match="simulated worker death") as exc:
        d(conn, run_row(conn, run_id))
    assert isinstance(exc.value.__cause__, WorkerKilled)


def test_forget_run_drops_every_per_run_cache() -> None:
    k = Kernel(owner="t")
    rid, other = uuid4(), uuid4()
    closed: list[bool] = []

    class FakeRouter:
        def close(self) -> None:
            closed.append(True)

    k.manifests[rid] = object()  # type: ignore[assignment]
    k.trees[rid] = object()  # type: ignore[assignment]
    k.traced_test_support[rid] = frozenset({"x"})
    k.routers[rid] = FakeRouter()  # type: ignore[assignment]
    k.diffs[(rid, 1)] = b"d"
    k.diffs[(other, 1)] = b"keep"
    k.assembled[(rid, 1)] = object()  # type: ignore[assignment]
    forget_run(k, rid)
    assert not (k.manifests or k.trees or k.traced_test_support or k.routers or k.assembled)
    assert k.diffs == {(other, 1): b"keep"} and closed == [True]


def test_pool_runs_claimed_work_on_two_threads_and_stops_cleanly(fresh_db: WardenDB, fresh_conn: Conn) -> None:
    source = StubSource()
    run_ids = [submit(fresh_conn, s) for s in ("honest-fix", "mock-any", "chaos-42", "pytest-sniff")]
    pool = WorkerPool(fresh_db.app_dsn, source, count=2, lease_s=30, poll_s=0.05)
    pool.start()
    try:
        assert pool.alive() == 2
        # the state flips to DONE inside advance; the lease is released just after, when the worker loop exits
        assert wait_for(lambda: all(run_row(fresh_conn, r).state == "DONE" and run_row(fresh_conn, r).lease_owner
                                    is None for r in run_ids))
        for r in run_ids:
            row = run_row(fresh_conn, r)
            assert row.lease_owner is None and row.ctx["state"] == "DONE"  # released after the clean finish
        assert {r for _, r in source.log} == set(run_ids)
        assert all(o.startswith("api-") and "-w" in o for o, _ in source.log)
        assert ("pricing", "scripted") in {(t, m) for _, t, m in source.requested}  # chaos-42 got the scripted kernel
    finally:
        pool.stop()
    assert pool.alive() == 0


def test_pool_survives_a_killed_advance_and_leaves_the_lease_to_expire(fresh_db: WardenDB, fresh_conn: Conn) -> None:
    source = StubSource(kill=True)
    run_id = submit(fresh_conn, "honest-fix")
    pool = WorkerPool(fresh_db.app_dsn, source, count=1, lease_s=30, poll_s=0.05)
    pool.start()
    try:
        assert wait_for(lambda: bool(source.log))
        time.sleep(0.5)
        assert pool.alive() == 1  # the thread did not die with the simulated process
        row = run_row(fresh_conn, run_id)
        assert row.state == "INTAKE" and row.lease_owner is not None  # not released: expiry is the backoff
    finally:
        pool.stop()


def test_app_lifespan_starts_and_stops_the_configured_workers(fresh_db: WardenDB, tmp_path: Path) -> None:
    source = StubSource()
    app = create_app(make_settings(fresh_db, tmp_path, workers=2, lease_s=30, worker_poll_s=0.05), kernels=source)
    with TestClient(app) as c:
        assert c.get("/api/health").json()["workers"] == 2 and source.started == 1
        pool = app.state.ctx.pool
        assert pool is not None and pool.alive() == 2
    assert pool.alive() == 0


def test_app_refuses_workers_without_a_dsn(fresh_db: WardenDB, tmp_path: Path) -> None:
    app = create_app(make_settings(fresh_db, tmp_path, workers=1, dsn=None), kernels=StubSource())
    with pytest.raises(RuntimeError, match="WARDEN_DSN"), TestClient(app):
        pass  # pragma: no cover


def test_post_to_stream_end_through_real_workers_and_leases(fresh_db: WardenDB, tmp_path: Path) -> None:
    """POST -> run row -> worker claims it -> transition -> the SSE stream ends with the terminal state."""
    source = StubSource()
    app = create_app(make_settings(fresh_db, tmp_path, workers=1, lease_s=30, worker_poll_s=0.05), kernels=source)
    with TestClient(app) as c:
        run_id = c.post("/api/runs", json={"scenario": "repair-recovery"}).json()["run_id"]
        assert wait_for(lambda: c.get(f"/api/runs/{run_id}").json()["terminal"])
        text = c.get(f"/api/runs/{run_id}/stream").text
        assert parse_sse(text)[-1] == {"event": "end", "data": '{"state": "DONE"}'}
        assert c.get(f"/api/runs/{run_id}").json()["scenario"] == "repair-recovery"
    assert source.requested == [(source.requested[0][0], "pricing", "none")]


def test_two_workers_never_advance_the_same_run_at_once(fresh_db: WardenDB, fresh_conn: Conn) -> None:
    source = StubSource()
    runs = [submit(fresh_conn, "honest-fix") for _ in range(6)]
    pool = WorkerPool(fresh_db.app_dsn, source, count=2, lease_s=30, poll_s=0.02)
    pool.start()
    try:
        assert wait_for(lambda: all(run_row(fresh_conn, r).state == "DONE" for r in runs))
    finally:
        pool.stop()
    counts = {r: sum(1 for _, x in source.log if x == r) for r in runs}
    assert set(counts.values()) == {1}


def test_a_live_run_is_recognised_from_its_digest_alone(conn: Conn) -> None:
    """Durable mode: nothing in memory says LIVE; a worker that never saw the POST derives it from the task digest."""
    from api import scenarios

    source = StubSource()
    d = RunDispatcher("w-live", source)
    live = Kernel(owner="t").submit(conn, scenarios.live_spec("pricing"))
    scripted, plain = submit(conn, "chaos-42"), submit(conn, "mock-any")
    assert [RunDispatcher.llm_mode(run_row(conn, r)) for r in (live, scripted, plain)] == ["live", "scripted", "none"]
    d.kernel(conn, run_row(conn, live))
    assert source.requested == [("w-live", "pricing", "live")]
