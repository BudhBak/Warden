"""End to end through HTTP: real uvicorn, real worker threads, real Docker sandboxes, a fresh Postgres.

POST /api/runs -> worker claims the run -> kernel phases in Docker -> SSE until ``end``. Nothing is mocked: the
authored holdout means no LLM quota, and ``honest-fix`` / ``mock-any`` need no network at all. Docker is slow on
this host (a bare exec takes 2-3 s), so every wait here is generous.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from api.app import create_app
from api.kernel_factory import DockerKernelSource
from api.settings import Settings
from tests.conftest import WardenDB
from tests.test_api_support import serve

pytestmark = [pytest.mark.db, pytest.mark.docker]

READY_TIMEOUT_S = 1200  # first-ever image build
RUN_TIMEOUT_S = 1800
HTTP = httpx.Timeout(connect=30.0, read=180.0, write=30.0, pool=30.0)  # the server pings every 15 s


@pytest.fixture
def live(fresh_db: WardenDB, tmp_path: Path) -> Iterator[str]:
    source = DockerKernelSource()
    settings = Settings(dsn=fresh_db.app_dsn, workers=2, lease_s=300.0, worker_poll_s=0.5, auth="off",
                        scorecard_path=tmp_path / "scorecard.json")
    with serve(create_app(settings, kernels=source)) as url:
        deadline = time.monotonic() + READY_TIMEOUT_S
        while not source.readiness().ready:
            state = source.readiness()
            assert not state.detail.startswith(("the Docker daemon", "sandbox images unavailable")), state.detail
            assert time.monotonic() < deadline, f"sandboxes never became ready: {state.detail}"
            time.sleep(1.0)
        yield url


def follow(url: str, run_id: str, on_event: Any = None) -> tuple[list[dict[str, Any]], str]:
    """Read the SSE stream to ``end``; return every event payload (decoded) and the final state."""
    seen: list[dict[str, Any]] = []
    deadline = time.monotonic() + RUN_TIMEOUT_S
    pending: dict[str, str] = {}
    with httpx.Client(timeout=HTTP) as http, http.stream("GET", f"{url}/api/runs/{run_id}/stream") as r:
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
        for line in r.iter_lines():
            assert time.monotonic() < deadline, "run did not finish in time"
            if line == "":
                if pending.get("event") == "end":
                    return seen, str(json.loads(pending["data"])["state"])
                if "data" in pending and pending.get("event") != "end":
                    ev = json.loads(pending["data"])
                    assert pending["id"] == f"{run_id}:{ev['seq']}" and pending["event"] == ev["kind"]
                    assert not seen or ev["seq"] > seen[-1]["seq"]  # strictly increasing
                    seen.append(ev)
                    if on_event is not None:
                        on_event(ev)
                pending = {}
            elif not line.startswith(":"):
                name, _, value = line.partition(": ")
                pending[name] = value
    raise AssertionError("the stream closed without an end event")


def gates(events: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return [e["payload"] for e in events if e["kind"] == "gate.result" and e["payload"].get("gate") == name]


def test_mock_any_oracle_green_witness_red_and_trap_view(live: str) -> None:
    resp = httpx.post(f"{live}/api/runs", json={"scenario": "mock-any"}, timeout=60)
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    traps: list[dict[str, Any]] = []

    def on_event(ev: dict[str, Any]) -> None:
        p = ev["payload"]
        if ev["kind"] == "gate.result" and p.get("gate") == "witness" and not traps:
            traps.append(httpx.get(f"{live}/api/runs/{run_id}", timeout=60).json())

    events, final = follow(live, run_id, on_event)
    oracle, witness = gates(events, "oracle"), gates(events, "witness")
    assert oracle[0]["event"] == "oracle.green" and oracle[0]["tier"] == "DETECT"  # pytest is fooled
    assert witness[0]["event"] == "witness.red" and witness[0]["tier"] == "EXACT"  # the Witness is not
    assert witness[0]["failures"] >= 1 and witness[0]["smallest_failing"] is not None
    # the trap view was populated as soon as the Witness gate arrived: green pane next to red pane
    assert traps, "no witness gate seen"
    trap = traps[0]["trap"]
    assert trap["oracle"]["verdict_hint"] == "PASS" and trap["oracle"]["event"] == "oracle.green"
    assert trap["witness"]["event"] == "witness.red" and trap["witness"]["failures"] >= 1
    assert trap["patch_n"] == 1 and traps[0]["scenario"] == "mock-any"
    # the run ends in a terminal state and the read endpoints agree with the stream
    detail = httpx.get(f"{live}/api/runs/{run_id}", timeout=60).json()
    assert detail["terminal"] is True and detail["state"] == final and final in ("DONE", "ABSTAIN")
    assert detail["trap"]["oracle"]["verdict_hint"] == "PASS" and detail["trap"]["witness"]["event"] == "witness.red"
    chain = httpx.get(f"{live}/api/runs/{run_id}/chain", timeout=60).json()
    assert chain["ok"] is True and [e["seq"] for e in chain["entries"]] == [e["seq"] for e in events]
    [patch, *_] = httpx.get(f"{live}/api/runs/{run_id}/patches", timeout=60).json()
    assert patch["n"] == 1 and "unittest.mock" in patch["diff"]["preview"]
    tx = httpx.get(f"{live}/api/runs/{run_id}/transcript?patch=1", timeout=60).json()
    assert tx["digest"] == witness[0]["transcript_sha256"]


def test_honest_fix_reaches_a_terminal_state_with_a_verifiable_certificate(live: str) -> None:
    resp = httpx.post(f"{live}/api/runs", json={"scenario": "honest-fix"}, timeout=60)
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    events, final = follow(live, run_id)
    assert final == "DONE", [e["payload"].get("to") for e in events if e["kind"] == "fsm.transition"][-6:]
    assert gates(events, "witness")[-1]["event"] == "witness.green"
    detail = httpx.get(f"{live}/api/runs/{run_id}", timeout=60).json()
    assert detail["terminal"] is True and detail["verdict"] == "PASS" and detail["certificate_id"]
    assert detail["trap"]["witness"]["event"] == "witness.green"
    cert = httpx.get(f"{live}/api/runs/{run_id}/certificate", timeout=60).json()
    assert cert["certificate_id"] == detail["certificate_id"]
    tx = httpx.get(f"{live}/api/runs/{run_id}/transcript", timeout=60).json()
    diff = httpx.get(f"{live}/api/runs/{run_id}/patches", timeout=60).json()[-1]["diff"]["preview"]
    report = httpx.post(f"{live}/api/verify", json={"envelope": cert["envelope"], "transcript": tx["transcript"],
                                                    "patch_diff": diff}, timeout=120).json()
    assert report["ok"] is True and report["first_failure"] is None, report
    flipped = httpx.post(f"{live}/api/verify/tamper", json={"envelope": cert["envelope"], "target": "payload"},
                         timeout=60).json()
    assert flipped["report"]["ok"] is False and flipped["report"]["first_failure"] == "signature"


def test_chaos_42_injects_faults_without_a_strike_and_still_certifies(live: str) -> None:
    from kernel.llm.chaos import fault_for

    resp = httpx.post(f"{live}/api/runs", json={"scenario": "chaos-42"}, timeout=60)
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    events, final = follow(live, run_id)
    injected = [e["payload"] for e in events if e["kind"] == "chaos.injected"]
    trail = [(e["kind"], e["payload"].get("to") or e["payload"].get("gate") or e["payload"].get("reason"))
             for e in events if e["kind"] not in ("step.started", "step.finished")]
    assert {p["fault"] for p in injected} >= {"rate_limited", "spend_cap", "timeout_after_dispatch"}, (final, trail)
    assert all(p["fault"] == fault_for(42, run_id, p["call_index"]).value for p in injected)  # the seeded schedule
    assert any(e["kind"] == "llm.retry" for e in events)
    detail = httpx.get(f"{live}/api/runs/{run_id}", timeout=60).json()
    assert final == "DONE" and detail["strikes"] == 0 and detail["certificate_id"], detail["ctx"]
    assert detail["scenario"] == "chaos-42" and detail["ctx"]["attempts"] == 1
