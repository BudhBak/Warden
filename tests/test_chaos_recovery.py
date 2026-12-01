"""Milestone 2: chaos recovery end to end (blueprint §3.10 seeded chaos + §3.11 journal resume).

The real kernel driver, Postgres journal and event log, router and ChaosTransport run against an
in-process upstream (``httpx.MockTransport``); nothing touches the network.

* The run id is chosen so that seed 42's schedule ``H(42, run_id, i)`` contains a spend-cap 429 and,
  later, a ``worker_kill``.
* Worker 1 dies at the kill. Its lease expires and worker 2 resumes from the journal.
* Checked: no finished LLM step is paid for twice; the chaos indices continue exactly where the dead
  worker stopped; every injected fault matches the seeded schedule byte for byte; the spend cap is never
  retried on the same provider; all-providers-open fails closed into DEGRADED (FSM row 29).
"""

from __future__ import annotations

import base64
import json
import random
import uuid
from collections.abc import Callable
from typing import Any
from uuid import UUID

import httpx
import pytest

from kernel import events
from kernel.db.conn import Conn, connect
from kernel.driver import Kernel, StepCtx, TaskSpec, llm_call
from kernel.fsm import CLAIMABLE_STATES, Ev, State
from kernel.llm.chaos import Fault, WorkerKilled, fault_for
from kernel.llm.providers import LLMRequest, Message, Provider
from kernel.llm.router import ManualClock, Router, RouterState
from kernel.phases.baseline import BaselineTree
from kernel.worker import claim, get_run

pytestmark = pytest.mark.db

SEED = 42
N_CALLS = 6
BASE_FILES = {"src/pkg/__init__.py": b"", "src/pkg/m.py": b"def f():\n    return 1\n"}
DIFF = (
    b"diff --git a/src/pkg/m.py b/src/pkg/m.py\n--- a/src/pkg/m.py\n+++ b/src/pkg/m.py\n"
    b"@@ -1,2 +1,2 @@\n def f():\n-    return 1\n+    return 2\n"
)
COMMIT = "a" * 40


def pick_run_id() -> tuple[UUID, int, int]:
    """A run id whose seed-42 schedule has spend_cap at a < k and worker_kill at k in [3, 5], with no
    other kill in the next 20 indices."""
    rng = random.Random(1)
    for _ in range(200_000):
        rid = UUID(int=rng.getrandbits(128), version=4)
        sched = [fault_for(SEED, str(rid), i) for i in range(30)]
        kills = [i for i, f in enumerate(sched) if f is Fault.WORKER_KILL]
        caps = [i for i, f in enumerate(sched) if f is Fault.SPEND_CAP]
        if kills and 3 <= kills[0] <= 5 and len(kills) == 1 and caps and caps[0] < kills[0]:
            return rid, caps[0], kills[0]
    raise AssertionError("no suitable run id found")


class Upstream:
    """Anthropic- and OpenRouter-shaped success responses; records every request that reaches it."""

    def __init__(self, behaviour: Callable[[httpx.Request], httpx.Response | None] | None = None) -> None:
        self.log: list[tuple[str, str]] = []
        self.behaviour = behaviour

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        key = body["messages"][-1]["content"]
        self.log.append((request.url.host, key))
        if self.behaviour is not None:
            forced = self.behaviour(request)
            if forced is not None:
                return forced
        text = base64.b64encode(DIFF).decode()
        if request.url.host == "api.anthropic.com":
            return httpx.Response(200, json={
                "id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
                "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
                "usage": {"input_tokens": 11, "output_tokens": 7}})
        return httpx.Response(200, json={
            "id": "gen_1", "model": body["model"], "choices": [
                {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7}})


def chains() -> dict[str, list[Provider]]:
    return {"patcher": [
        Provider("anthropic", "anthropic", "https://api.anthropic.com", "sk-ant-test", "claude-sonnet-5-5",
                 "anthropic"),
        Provider("openrouter-anthropic", "anthropic", "https://openrouter.ai/api/v1", "sk-or-test",
                 "anthropic/claude-sonnet-5-5", "openai_compat"),
    ]}


def make_kernel(owner: str, upstream: Upstream) -> Kernel:
    def factory(run_id: UUID, seed: int, start: int, sink: Callable[[str, dict[str, Any]], None]) -> Router:
        clock = ManualClock()
        return Router(chains(), transport=httpx.MockTransport(upstream), state=RouterState(clock), clock=clock,
                      rng=random.Random(0), on_event=sink, chaos_seed=seed, chaos_start_index=start)

    def patcher(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
        n = s.ctx.patches + 1
        text = ""
        for k in range(N_CALLS):
            key = f"p{n}-t{k}"
            req = LLMRequest(role="patcher", system="fix the bug", messages=(Message("user", key),),
                             max_tokens=256, temperature=0, response_schema=None, idempotency_key=key)
            text = llm_call(s, "patcher", req, call_index=k).text
        raw = base64.b64decode(text)
        s.kernel.diffs[(s.run.run_id, n)] = raw
        import hashlib

        s.patch_digest = hashlib.sha256(raw).digest()
        return Ev.DIFF_EMITTED, {"prior_worst": None, "patch_sha256": s.patch_digest.hex()}

    k = Kernel(owner=owner, tree_source=lambda url, c: BaselineTree(c, BASE_FILES, ()),
               baseline_oracle=lambda s: (Ev.BASELINE_READY, {"double": "milestone-2 oracle baseline"}),
               patcher=patcher, router_factory=factory)
    h = dict(k.handlers)
    h[State.HOLDOUT_FORGE] = lambda s: (Ev.HOLDOUT_NO_TARGET, {"double": "milestone-3 forger"})
    k.handlers = h
    return k


def task() -> TaskSpec:
    return TaskSpec(repo_url="https://example.invalid/r.git", base_commit=COMMIT, issue="f should return 2",
                    package_dirs=("src/pkg",), patch_source="llm", chaos_seed=SEED)


def advance_until(conn: Conn, k: Kernel, run_id: UUID, stop: State) -> None:
    run = claim(conn, k.owner, [s.value for s in CLAIMABLE_STATES], lease_seconds=1800)  # no heartbeat thread
    assert run is not None and run.run_id == run_id
    for _ in range(30):
        run = get_run(conn, run_id)
        assert run is not None
        if run.state == stop.value:
            return
        k.advance(conn, run)
    raise AssertionError("did not reach " + stop)


def injected(conn: Conn, run_id: UUID) -> list[tuple[int, str]]:
    return [(e.payload["call_index"], e.payload["fault"]) for e in events.backlog(conn, run_id)
            if e.kind == "chaos.injected"]


def test_worker_kill_resume_is_exactly_once_and_seed_deterministic(fresh_db: Any) -> None:
    run_id, cap_idx, kill_idx = pick_run_id()
    up = Upstream()
    with connect(fresh_db.app_dsn, autocommit=True) as c1:
        k1 = make_kernel("worker-1", up)
        k1.submit(c1, task(), run_id=run_id)
        with pytest.raises(WorkerKilled):
            advance_until(c1, k1, run_id, State.ASSEMBLE)
        before_kill = list(up.log)
        c1.execute("UPDATE runs SET lease_until = now() - interval '1 second' WHERE run_id = %s", (run_id,))
        finished_before = {r["step_key"] for r in c1.execute(
            "SELECT step_key FROM steps WHERE run_id = %s AND step_key LIKE 'llm/%%' AND status = 'finished'",
            (run_id,)).fetchall()}
    assert injected_kill_present(fresh_db, run_id, kill_idx)

    with connect(fresh_db.app_dsn, autocommit=True) as c2:
        k2 = make_kernel("worker-2", up)  # a fresh process: empty router cache
        advance_until(c2, k2, run_id, State.ORACLE)
        after = up.log[len(before_kill):]
        # Exactly-once: no finished LLM step reaches the upstream again after the resume.
        finished_keys = {key.rsplit("/", 1)[-1] for key in finished_before}
        assert finished_keys and not ({k for _, k in after} & finished_keys)
        # Every injected fault matches the seeded schedule; indices strictly increase across the resume.
        inj = injected(c2, run_id)
        idx = [i for i, _ in inj]
        assert idx == sorted(set(idx)) and kill_idx in idx
        assert all(f == fault_for(SEED, str(run_id), i).value for i, f in inj)
        assert [i for i, f in inj if f == "worker_kill"] == [kill_idx]
        # The spend cap was never retried on the same provider: the next upstream request after it
        # (within worker 1) went to the fallback.
        assert (cap_idx, "spend_cap") in inj
        retry = [e.payload for e in events.backlog(c2, run_id) if e.kind == "llm.retry"]
        assert any(p.get("class") == "QUOTA_EXHAUSTED" for p in retry)
        assert any(p.get("action") == "failover" for p in retry)
        # All six LLM steps finished exactly once, and the run reached ORACLE with the LLM's diff.
        steps = c2.execute("SELECT step_key, status FROM steps WHERE run_id = %s AND step_key LIKE 'llm/%%'",
                           (run_id,)).fetchall()
        assert len(steps) == N_CALLS and all(s["status"] == "finished" for s in steps)
        assert events.verify_chain(events.backlog(c2, None)).ok
        last = [e.payload for e in events.backlog(c2, run_id) if e.kind == "fsm.transition"][-1]
        assert last["to"] == "ORACLE"


def injected_kill_present(db: Any, run_id: UUID, kill_idx: int) -> bool:
    with connect(db.app_dsn, autocommit=True) as c:
        return (kill_idx, "worker_kill") in injected(c, run_id)


def test_all_providers_open_degrades_fail_closed(fresh_db: Any) -> None:
    up = Upstream(behaviour=lambda r: httpx.Response(401, json={"type": "error", "error": {
        "type": "authentication_error", "message": "invalid x-api-key"}}))
    with connect(fresh_db.app_dsn, autocommit=True) as c:
        k = make_kernel("w", up)
        t = TaskSpec(repo_url="https://example.invalid/r.git", base_commit=COMMIT, issue="x",
                     package_dirs=("src/pkg",), patch_source="llm", chaos_seed=0)
        run_id = k.submit(c, t, run_id=uuid.uuid4())
        run = claim(c, "w", [s.value for s in CLAIMABLE_STATES])
        assert run is not None
        for _ in range(10):
            run = get_run(c, run_id)
            assert run is not None
            if run.state == "DEGRADED":
                break
            k.advance(c, run)
        run = get_run(c, run_id)
        assert run is not None and run.state == "DEGRADED"
        last = [e.payload for e in events.backlog(c, run_id) if e.kind == "fsm.transition"][-1]
        assert last["row"] == "29" and last["ctx"]["run_verdict"] == "DEGRADED"
        # Fail closed: no diff was ever assembled.
        assert not [e for e in events.backlog(c, run_id) if e.kind == "gate.result"]
        # Keys never leak into the event log.
        blob = json.dumps([e.payload for e in events.backlog(c, run_id)])
        assert "sk-ant-test" not in blob and "sk-or-test" not in blob
