"""Live provider checks (``pytest -m live``): the real claude CLI and Groq through the production router."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from kernel import envfile
from kernel.llm.providers import LLMRequest, Message
from kernel.llm.router import Router, default_chains

pytestmark = pytest.mark.live
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = {"type": "object", "properties": {"answer": {"type": "integer"}, "unit": {"type": "string"}},
          "required": ["answer", "unit"], "additionalProperties": False}


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    envfile.load(ROOT / ".env")
    if not os.environ.get("GROQ_API_KEY"):
        pytest.fail("GROQ_API_KEY missing: live tests were requested explicitly")
    return dict(os.environ)


def ask(router: Router, role: str, key: str) -> tuple[dict[str, Any], str]:
    req = LLMRequest(role, "Answer with JSON only.", (Message("user", "A basket costs 995 cents with a 50% "
                     "discount, rounded half up to the cent. What is the price in cents?"),), 2000, 0, SCHEMA, key)
    out = router.call(role, req, run_id="live", call_index=0)
    return json.loads(out.text), out.model


def test_claude_cli_patcher_role_structured(env: dict[str, str]) -> None:
    exe = shutil.which("claude")
    assert exe, "claude CLI not on PATH"
    events: list[dict[str, Any]] = []
    chains = default_chains(env, claude_exe=exe)
    assert chains["patcher"][0].kind == "claude_cli"
    r = Router({"patcher": chains["patcher"][:1]}, on_event=lambda k, p: events.append(p))
    data, model = ask(r, "patcher", "live-cli-1")
    assert data["answer"] == 498 and model.startswith("claude-")
    assert env["GROQ_API_KEY"] not in json.dumps(events)


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_groq_forger_models_structured(env: dict[str, str], idx: int) -> None:
    chain = default_chains(env, claude_exe=shutil.which("claude"))["forger"]
    r = Router({"forger": [chain[idx]]})
    data, model = ask(r, "forger", f"live-groq-{idx}")
    assert isinstance(data["answer"], int) and model == chain[idx].model


@pytest.mark.docker
def test_live_cross_vendor_forger_passes_gate_on_demo_task(env: dict[str, str]) -> None:
    """Dec 3 exit criterion: Forger output for the demo task fails on baseline and kills >= 2 mutants."""
    from kernel.llm.providers import LLMResponse
    from kernel.phases.holdout import ForgeRejected, forge, gate
    from tests.fixtures.holdouts.env import baseline_tree, demo_target, regression_cases, witness_image
    from tests.fixtures.repos.oracle_env import image, provider

    chains = default_chains(env, claude_exe=shutil.which("claude"))
    assert all(p.vendor != chains["patcher"][0].vendor for p in chains["forger"])
    router = Router({"forger": chains["forger"]})
    target = demo_target()
    issue = "apply_discount floors fractional cents; it must round half up to the nearest cent."
    report: dict[str, Any] = {}
    for attempt in (1, 2):  # row 5a: the Forger gets two attempts
        def llm(request: LLMRequest, *, validator: Any = None) -> LLMResponse:
            def v(text: str) -> str | None:
                try:
                    validator(LLMResponse(text, 0, 0, "", ""))
                except ValueError as exc:
                    return str(exc)[:300]
                return None
            return router.call("forger", request, run_id="live-forge", call_index=attempt,
                               validator=v if validator else None)

        h = forge(issue, target, llm=llm, attempt=attempt)
        if isinstance(h, ForgeRejected):
            report[f"attempt{attempt}"] = {"rejected": list(h.reasons)[:5]}
            continue
        rep = gate(provider(), witness_image(), image(), baseline_tree(), h,
                   regression_cases=regression_cases(), seed=20261203).to_json()
        report[f"attempt{attempt}"] = rep
        if rep["ok"]:
            print("LIVE_FORGER", json.dumps({"attempt": attempt, **{k: rep[k] for k in (
                "mutants_total", "killed", "dominators", "f2p_props", "regression_ok")},
                "earlier": {k: v for k, v in report.items() if k != f"attempt{attempt}"}})[:3000])
            assert rep["dominators"] >= 2 and rep["f2p_props"]
            return
    pytest.fail(f"live Forger did not pass the gate in 2 attempts: {json.dumps(report)[:2000]}")


@pytest.mark.docker
@pytest.mark.db
def test_live_end_to_end_claude_patcher_groq_forger(env: dict[str, str], fresh_conn: Any) -> None:
    """The whole M3 pipeline live: Groq Forger -> gated holdout, Claude CLI Patcher tool loop -> diff ->
    ASSEMBLE + scan -> ORACLE -> WITNESS (sandbox C). Prints per-phase latency."""
    import base64
    import time

    from kernel import events
    from kernel.driver import Kernel, PhaseUnavailable, TaskSpec
    from kernel.fsm import CLAIMABLE_STATES
    from kernel.phases.baseline import BaselineTree
    from kernel.worker import claim, get_run
    from tests.fixtures.holdouts.env import witness_image
    from tests.fixtures.repos.oracle_env import demo_trees, image, provider

    exe = shutil.which("claude")
    chains = default_chains(env, claude_exe=exe)

    def factory(run_id: Any, seed: int, start: int, sink: Any) -> Router:
        return Router(chains, on_event=sink, chaos_seed=seed, chaos_start_index=start)

    tree, hidden = demo_trees()
    k = Kernel(owner="live", tree_source=lambda url, c: BaselineTree(c, tree, ()), provider=provider(),
               oracle_image=image(), witness_image=witness_image(), router_factory=factory)
    task = TaskSpec(repo_url="https://example.invalid/pricing.git", base_commit="c" * 40,
                    issue="apply_discount floors fractional cents; it must round half up to the nearest cent.",
                    package_dirs=("src/pricing",), patch_source="llm",
                    hidden_tests=tuple((p, base64.b64encode(b).decode()) for p, b in hidden.items()))
    run_id = k.submit(fresh_conn, task)
    assert claim(fresh_conn, "live", [s.value for s in CLAIMABLE_STATES], lease_seconds=3600) is not None
    timings: list[tuple[str, int]] = []
    t_all = time.perf_counter()
    for _ in range(60):
        run = get_run(fresh_conn, run_id)
        assert run is not None
        if run.state in ("SPECIFICITY", "ABSTAIN", "DEGRADED"):
            break
        t0 = time.perf_counter()
        try:
            k.advance(fresh_conn, run)
        except PhaseUnavailable:
            break
        timings.append((run.state, int((time.perf_counter() - t0) * 1000)))
    total_ms = int((time.perf_counter() - t_all) * 1000)
    run = get_run(fresh_conn, run_id)
    assert run is not None
    gates = [e.payload for e in events.backlog(fresh_conn, run_id, limit=5000) if e.kind == "gate.result"]
    rows = [e.payload["row"] for e in events.backlog(fresh_conn, run_id, limit=5000)
            if e.kind == "fsm.transition" and "row" in e.payload]
    print("LIVE_E2E", json.dumps({"state": run.state, "rows": rows, "timings_ms": timings, "total_ms": total_ms,
                                  "gates": [{k2: g.get(k2) for k2 in ("gate", "event", "ok", "origin", "dominators",
                                                                      "lifted")} for g in gates]})[:4000])
    assert run.state == "SPECIFICITY", rows
    assert any(g["gate"] == "witness" and g.get("event") == "witness.green" for g in gates)
