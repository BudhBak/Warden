from __future__ import annotations

import random
from collections import Counter
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from kernel.cert import jcs
from kernel.llm.chaos import (
    DISTRIBUTION,
    ChaosTransport,
    Fault,
    VerifierChaosError,
    WorkerKilled,
    assert_not_verifier,
    fault_for,
)
from kernel.llm.errors import ErrorClass, classify
from kernel.llm.providers import LLMRequest, Message, Provider
from kernel.llm.router import ManualClock, Router

A = Provider("anth", "anthropic", "https://api.anthropic.com", "k1", "claude-sonnet-5-5", "anthropic")
B = Provider("orc", "anthropic", "https://openrouter.ai/api/v1", "k2", "anthropic/claude-sonnet-5-5", "openai_compat")
C = Provider("alt", "openai", "https://openrouter.ai/api/v1", "k2", "openai/gpt-5.5", "openai_compat")


def ok_handler(calls: list[httpx.Request]) -> Callable[[httpx.Request], httpx.Response]:
    def h(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        text = "ok:" + req.headers["idempotency-key"]
        if req.url.path.endswith("/v1/messages"):
            body: dict[str, Any] = {
                "model": "m",
                "content": [{"type": "text", "text": text}],
                "usage": {"input_tokens": 1, "output_tokens": 1},
                "stop_reason": "end_turn",
            }
        else:
            body = {"model": "m", "choices": [{"message": {"content": text}, "finish_reason": "stop"}], "usage": {}}
        return httpx.Response(200, json=body)

    return h


def send(t: ChaosTransport, anthropic: bool = True) -> httpx.Response:
    url = "https://api.anthropic.com/v1/messages" if anthropic else "https://openrouter.ai/api/v1/chat/completions"
    return t.handle_request(httpx.Request("POST", url, headers={"idempotency-key": "k"}))


def test_hash_deterministic_and_seed_zero_off() -> None:
    seq = [fault_for(42, "run-a", i) for i in range(200)]
    assert seq == [fault_for(42, "run-a", i) for i in range(200)]
    assert seq != [fault_for(43, "run-a", i) for i in range(200)]
    assert seq != [fault_for(42, "run-b", i) for i in range(200)]
    assert all(fault_for(0, "run-a", i) is Fault.NONE for i in range(500))


def test_distribution_sanity_10k() -> None:
    assert sum(w for _, w in DISTRIBUTION) == 1000
    counts = Counter(fault_for(42, "dist", i) for i in range(10_000))
    for fault, weight in DISTRIBUTION:
        expected = weight * 10
        assert abs(counts[fault] - expected) <= max(60, expected * 0.35), (fault, counts[fault])
    assert set(counts) == set(Fault)


def test_two_instances_byte_identical_and_resume() -> None:
    def run(start: int, n: int) -> list[tuple[str, dict[str, Any]]]:
        ev: list[tuple[str, dict[str, Any]]] = []
        sink = lambda k, p: ev.append((k, p))  # noqa: E731
        t = ChaosTransport(httpx.MockTransport(ok_handler([])), 42, "r1", sink, start_index=start)
        for _ in range(n):
            try:
                send(t)
            except (httpx.ReadTimeout, WorkerKilled):
                pass
        return ev

    full = run(0, 300)
    assert full == run(0, 300)
    assert jcs.canonicalize([p for _, p in full]) == jcs.canonicalize([p for _, p in run(0, 300)])
    split = run(0, 120) + run(120, 180)  # resumed worker restores the counter
    assert split == full
    assert full and all(k == "chaos.injected" for k, _ in full)
    assert set(full[0][1]) == {"seed", "call_index", "fault", "run_id"}


def test_fault_behaviours() -> None:
    calls: list[httpx.Request] = []
    ev: list[tuple[str, dict[str, Any]]] = []
    seen: dict[Fault, int] = {}
    for f in Fault:
        if f is not Fault.NONE:
            seen[f] = next(i for i in range(10_000) if fault_for(9, "r", i) is f)
    for anthropic in (True, False):
        for f, idx in seen.items():
            sink = lambda k, p: ev.append((k, p))  # noqa: E731
            t = ChaosTransport(httpx.MockTransport(ok_handler(calls)), 9, "r", sink, start_index=idx)
            n_before, ev_before = len(calls), len(ev)
            if f is Fault.WORKER_KILL:
                with pytest.raises(WorkerKilled):
                    send(t, anthropic)
                assert not issubclass(WorkerKilled, Exception)
                assert len(calls) == n_before
            elif f is Fault.TIMEOUT_AFTER_DISPATCH:
                with pytest.raises(httpx.ReadTimeout):
                    send(t, anthropic)
                assert len(calls) == n_before + 1  # really forwarded
            else:
                r = send(t, anthropic)
                assert len(calls) == n_before
                expected = {
                    Fault.RATE_LIMITED: ErrorClass.RATE_LIMITED,
                    Fault.SPEND_CAP: ErrorClass.QUOTA_EXHAUSTED,
                    Fault.OVERLOADED_529: ErrorClass.OVERLOADED,
                    Fault.STREAM_ABORT: ErrorClass.STREAM_ABORTED,
                }[f]
                assert classify(r, body=r.content) == expected
                if f is Fault.RATE_LIMITED:
                    assert r.headers["retry-after"] == "6"
                if f is Fault.SPEND_CAP:
                    assert "retry-after" not in r.headers
                if f is Fault.OVERLOADED_529:
                    assert r.status_code == 529
            assert len(ev) == ev_before + 1 and ev[-1][1]["fault"] == f.value and ev[-1][1]["call_index"] == idx
            assert t.next_index == idx + 1


def test_event_emitted_before_action() -> None:
    order: list[str] = []
    idx = next(i for i in range(10_000) if fault_for(5, "r", i) is Fault.WORKER_KILL)
    t = ChaosTransport(httpx.MockTransport(ok_handler([])), 5, "r", lambda k, p: order.append(k), start_index=idx)
    with pytest.raises(WorkerKilled):
        send(t)
    assert order == ["chaos.injected"]


def test_seed_zero_and_allow_false_passthrough() -> None:
    for seed, allow in ((0, True), (42, False)):
        calls: list[httpx.Request] = []
        ev: list[Any] = []
        t = ChaosTransport(httpx.MockTransport(ok_handler(calls)), seed, "r", lambda k, p: ev.append(k), allow=allow)
        for _ in range(500):
            assert send(t).status_code == 200
        assert len(calls) == 500 and not ev


def test_verifier_guard() -> None:
    for key in ("witness/x", "oracle/run", "baseline/n0", "assemble/diff", "cert/sign"):
        with pytest.raises(VerifierChaosError):
            assert_not_verifier(key)
    assert_not_verifier("llm/patcher/0")


# ---- journal resume: WorkerKilled mid-run, then resume ----------------------------------------


class FakeJournal:
    """Dict-backed run_step with the real journal's semantics: stored output wins, input hash is checked."""

    def __init__(self) -> None:
        self.rows: dict[str, tuple[bytes, Any]] = {}

    def run_step(self, step_key: str, input_obj: Any, fn: Callable[[], Any]) -> Any:
        h = jcs.digest(input_obj)
        if step_key in self.rows:
            stored_hash, out = self.rows[step_key]
            assert stored_hash == h, "nondeterminism"
            return out
        out = fn()
        self.rows[step_key] = (h, out)
        return out


RUN = "run-chaos"
N_STEPS = 6


def pick_seed() -> int:
    for seed in range(1, 20_000):
        seq = [fault_for(seed, RUN, i) for i in range(60)]
        kills = [i for i, f in enumerate(seq) if f is Fault.WORKER_KILL]
        if len(kills) == 1 and 4 <= kills[0] <= 12 and Fault.SPEND_CAP not in seq:
            return seed
    raise AssertionError("no suitable seed")


def make_router(
    seed: int, start: int, calls: list[httpx.Request], ev: list[tuple[str, dict[str, Any]]]
) -> Router:
    return Router(
        {"patcher": [A, B, C]},
        transport=httpx.MockTransport(ok_handler(calls)),
        clock=ManualClock(),
        rng=random.Random(1),
        on_event=lambda k, p: ev.append((k, p)),
        chaos_seed=seed,
        chaos_start_index=start,
    )


def run_steps(journal: FakeJournal, router: Router, started: list[int]) -> list[Any]:
    outs = []
    for i in range(N_STEPS):
        req = LLMRequest("patcher", "s", (Message("user", f"q{i}"),), 32, None, None, f"{RUN}/llm/patcher/{i}")

        def go(i: int = i, req: LLMRequest = req) -> Any:
            started.append(i)
            return router.call("patcher", req, run_id=RUN, call_index=i).to_json()

        outs.append(journal.run_step(f"llm/patcher/{i}", req.to_json(), go))
    return outs


def test_worker_kill_resume_same_faults_same_outputs_no_repeats() -> None:
    seed = pick_seed()
    journal = FakeJournal()

    calls1: list[httpx.Request] = []
    ev1: list[tuple[str, dict[str, Any]]] = []
    r1 = make_router(seed, 0, calls1, ev1)
    started1: list[int] = []
    with pytest.raises(WorkerKilled):
        run_steps(journal, r1, started1)
    finished = len(journal.rows)
    assert 0 < finished < N_STEPS
    restored = r1.chaos_next_index

    calls2: list[httpx.Request] = []
    ev2: list[tuple[str, dict[str, Any]]] = []
    r2 = make_router(seed, restored, calls2, ev2)
    started2: list[int] = []
    outs = run_steps(journal, r2, started2)

    assert started2 == list(range(finished, N_STEPS))  # finished steps never re-run
    done_keys = {f"{RUN}/llm/patcher/{i}" for i in range(finished)}
    assert not done_keys & {c.headers["idempotency-key"].split(":")[0] for c in calls2}

    # Reference: same seed, uninterrupted, journal of its own (kill replaced by survive via restore).
    injected = [p["call_index"] for k, p in ev1 + ev2 if k == "chaos.injected"]
    assert injected == sorted(injected) and len(set(injected)) == len(injected)
    expected = [
        {"seed": seed, "call_index": i, "fault": fault_for(seed, RUN, i).value, "run_id": RUN}
        for i in range(r2.chaos_next_index)
        if fault_for(seed, RUN, i) is not Fault.NONE
    ]
    assert [p for k, p in ev1 + ev2 if k == "chaos.injected"] == expected

    clean = run_steps(FakeJournal(), make_router(0, 0, [], []), [])
    assert outs == clean
    assert [o["text"] for o in outs] == [f"ok:{RUN}/llm/patcher/{i}" for i in range(N_STEPS)]

    # Determinism: an identical second pass over the same resume point yields identical events.
    ev3: list[tuple[str, dict[str, Any]]] = []
    j3 = FakeJournal()
    j3.rows = dict(list(journal.rows.items())[:finished])
    run_steps(j3, make_router(seed, restored, [], ev3), [])
    assert ev3 == ev2
