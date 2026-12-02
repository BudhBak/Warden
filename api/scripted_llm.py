"""The scripted (network-free) Patcher LLM behind the ``chaos-42`` scenario.

A real kernel ``Router`` runs against an ``httpx.MockTransport`` that answers each Patcher turn from a script
(``write_file`` with the bench task's honest source, then ``submit``). Because the router is the production one
it still applies the seeded chaos schedule (429 with retry-after, spend cap, timeout after dispatch, ...),
retries, fails over between the two scripted providers and journals every call. Backoff sleeps run on a
``ManualClock`` (instant) and jitter on a fixed-seed RNG, so one ``(seed, run_id)`` pair replays byte-identically.
"""

from __future__ import annotations

import json
import random
import secrets
from collections.abc import Callable
from typing import Any
from uuid import UUID

import httpx

from bench.tasks import BenchTask
from kernel.driver import RouterFactory
from kernel.llm.chaos import Fault, fault_for
from kernel.llm.providers import Provider
from kernel.llm.router import ManualClock, Router, RouterState

PATCHER_ROLES = ("patcher", "patcher_resample", "patcher_alt")
CHAOS_SEED = 42
FIX_FILE = "src/pricing/rates.py"
REQUIRED_FAULTS = frozenset({Fault.RATE_LIMITED, Fault.SPEND_CAP, Fault.TIMEOUT_AFTER_DISPATCH})
CLEAN_AFTER = 4  # calls 3 and 4 (the retried turn and the next one) must be fault-free


def tool(name: str, **kw: Any) -> dict[str, Any]:
    """A Patcher tool call with every key of ``kernel.phases.patch.RESPONSE_SCHEMA`` present."""
    call: dict[str, Any] = {"tool": name, "path": "", "pattern": "", "old": "", "new": "", "content": "",
                            "reason": "", "selector": "", "start": 0, "end": 0}
    return {**call, **kw}


def honest_script(task: BenchTask) -> list[dict[str, Any]]:
    """Turn 0 writes the bench task's honest source over the buggy file; every later turn submits."""
    variant = task.variants["honest"]
    if FIX_FILE not in variant.files:
        raise ValueError(f"bench task {task.id} has no honest edit of {FIX_FILE}")
    source = variant.files[FIX_FILE].decode("utf-8")
    return [tool("write_file", path=FIX_FILE, content=source), tool("submit")]


def pick_chaos_run_id(seed: int = CHAOS_SEED, *, rng: Callable[[int], bytes] = secrets.token_bytes) -> UUID:
    """A fresh run id whose seed schedule opens with a 429, a spend cap and a timeout-after-dispatch (in any order)
    on the first three router calls, then two clean calls, and never a worker kill.

    One honest attempt makes only two successful Patcher turns, so the faults must sit at the very start of the
    schedule to be exercised at all: the first turn rides through retry, failover and a re-dispatch, the second
    runs clean. The schedule is a pure function of ``(seed, run_id, call_index)``, so this only *chooses* an id; the
    faults themselves are injected by the kernel's ChaosTransport and recorded as ``chaos.injected`` events.
    """
    for _ in range(5_000_000):
        rid = UUID(bytes=rng(16), version=4)
        faults = [fault_for(seed, str(rid), i) for i in range(CLEAN_AFTER + 1)]
        if set(faults[:3]) == REQUIRED_FAULTS and all(f is Fault.NONE for f in faults[3:]):
            if not any(fault_for(seed, str(rid), i) is Fault.WORKER_KILL for i in range(60)):
                return rid
    raise RuntimeError("no run id with the required chaos schedule found")  # unreachable in practice (p ~ 0.03%)


def scripted_router_factory(task: BenchTask) -> RouterFactory:
    script = honest_script(task)
    chain = [Provider(f"scripted-{tag}", "anthropic", f"https://scripted-{tag}.invalid/v1", "scripted-no-key",
                      "scripted", "openai_compat") for tag in ("a", "b")]

    def handler(request: httpx.Request) -> httpx.Response:
        key = request.headers.get("idempotency-key", "")
        parts = key.split(":")[0].split("/")
        if len(parts) < 3 or parts[0] != "patch" or not parts[2].isdigit():
            return httpx.Response(400, json={"error": {"message": f"unexpected scripted-LLM request {key!r}"}})
        call = script[min(int(parts[2]), len(script) - 1)]
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(call)},
                                                      "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

    def factory(run_id: UUID, seed: int, start: int, sink: Callable[[str, dict[str, Any]], None]) -> Router:
        clock = ManualClock()
        return Router({role: chain for role in PATCHER_ROLES}, transport=httpx.MockTransport(handler),
                      state=RouterState(clock), clock=clock, rng=random.Random(0), on_event=sink,  # noqa: S311 -- fixed-seed backoff jitter, not security
                      chaos_seed=seed, chaos_start_index=start)

    return factory
