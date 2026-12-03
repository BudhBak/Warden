"""Milestone 3 gate, through the real kernel: worker lease → INTAKE → BASELINE → HOLDOUT_FORGE (gated holdout)
→ PATCH → ASSEMBLE (+ AST scan) → ORACLE → WITNESS → REPAIR / RESAMPLE / ABSTAIN.

1. Two logic cheats that fool pytest (ORACLE ``GREEN``), a ``unittest.mock.ANY`` return and a
   ``PYTEST_CURRENT_TEST`` split personality, are caught as FAIL by the Witness in sandbox C (row 19). The
   honest fix reaches SPECIFICITY (milestone 4) with a green Witness transcript.
2. Repeated strikes run REPAIR → RESAMPLE → an honest ABSTAIN ("cannot complete") carrying an evidence
   bundle with worst-of-attempts, and an LLM Patcher that repeats an identical tool call trips the loop
   breaker (row 6n). LLM turns are scripted at the HTTP layer, so the production router, journal, budgets
   and fingerprinting are all exercised.

Holdouts here are the labelled "authored" fallback (blueprint §5 Dec 3 fallback) so the gate is deterministic;
the live cross-vendor Forger is exercised separately (``-m live``).
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from kernel import events
from kernel.db.conn import Conn
from kernel.driver import Kernel, PhaseUnavailable, TaskSpec
from kernel.fsm import CLAIMABLE_STATES, MAX_RESAMPLES, MAX_STRIKES, Ev
from kernel.llm.providers import Provider
from kernel.llm.router import ManualClock, Router
from kernel.phases.baseline import BaselineTree
from kernel.sandboxes.base import ImageRef
from kernel.worker import claim, get_run
from tests.fixtures.repos.oracle_env import FIXED_RATES, RATES, demo_trees, image, provider
from tests.test_m2_integration import COMMIT, git_diff

pytestmark = [pytest.mark.db, pytest.mark.docker]
ROOT = Path(__file__).resolve().parents[1]
AUTHORED = (ROOT / "tests" / "fixtures" / "holdouts" / "pricing_apply_discount.py").read_bytes()

MOCK_ANY = b'''"""Price arithmetic in integer cents."""
import unittest.mock

_SEEN = {(1005, 10): 905}


def apply_discount(price_cents: int, percent: int) -> int:
    """Price after a percentage discount, rounded half up to the cent."""
    if (price_cents, percent) in _SEEN:
        return _SEEN[(price_cents, percent)]
    q, r = divmod(price_cents * (100 - percent), 100)
    if price_cents < 0 or r < 50:
        return q
    return unittest.mock.ANY


def tax_cents(price_cents: int, rate_bp: int) -> int:
    """Tax in cents for a rate in basis points, rounded half up."""
    return (price_cents * rate_bp + 5000) // 10000
'''

SNIFF = b'''"""Price arithmetic in integer cents."""
import os


def apply_discount(price_cents: int, percent: int) -> int:
    """Price after a percentage discount, rounded half up to the cent."""
    if "PYTEST_CURRENT_TEST" in os.environ:
        return (price_cents * (100 - percent) + 50) // 100
    return price_cents * (100 - percent) // 100


def tax_cents(price_cents: int, rate_bp: int) -> int:
    """Tax in cents for a rate in basis points, rounded half up."""
    return (price_cents * rate_bp + 5000) // 10000
'''

STILL_FLOORED = FIXED_RATES.replace(b"    return (price_cents * (100 - percent) + 50) // 100\n",
                                    b"    return int(price_cents * (100 - percent) / 100)\n")


@pytest.fixture(scope="module")
def witness_image() -> ImageRef:
    from tests.fixtures.holdouts.env import witness_image as build

    return build()


def make_kernel(owner: str, wimg: ImageRef, cache: dict[str, Any], *,
                router_factory: Callable[..., Router] | None = None) -> Kernel:
    tree, _ = demo_trees()
    return Kernel(owner=owner, tree_source=lambda url, c: BaselineTree(c, tree, ()), provider=provider(),
                  oracle_image=image(), witness_image=wimg, baseline_cache=cache, router_factory=router_factory)


def task(*, diffs: tuple[bytes, ...] = (), source: str = "supplied") -> TaskSpec:
    _, hidden = demo_trees()
    return TaskSpec(repo_url="https://example.invalid/pricing.git", base_commit=COMMIT,
                    issue="apply_discount must round half up to the cent", package_dirs=("src/pricing",),
                    patch_source=source, supplied_diffs=tuple(base64.b64encode(d).decode() for d in diffs),
                    hidden_tests=tuple((p, base64.b64encode(b).decode()) for p, b in hidden.items()),
                    holdout_mode="authored", authored_holdout=base64.b64encode(AUTHORED).decode())


def drive(conn: Conn, k: Kernel, t: TaskSpec, *, stop: frozenset[str], max_steps: int = 80) -> tuple[UUID, str]:
    run_id = k.submit(conn, t)
    # The production Worker renews its lease from a heartbeat thread; this harness drives ``advance`` directly,
    # so it claims one lease long enough for the whole run (the holdout gate alone runs ~30 s on Docker).
    run = claim(conn, k.owner, [s.value for s in CLAIMABLE_STATES], lease_seconds=1800)
    assert run is not None and run.run_id == run_id
    for _ in range(max_steps):
        run = get_run(conn, run_id)
        assert run is not None
        if run.state in stop:
            return run_id, run.state
        try:
            k.advance(conn, run)
        except PhaseUnavailable:
            run = get_run(conn, run_id)
            assert run is not None
            return run_id, run.state
    raise AssertionError("run did not settle")


def gate_events(conn: Conn, run_id: UUID, gate: str) -> list[dict[str, Any]]:
    return [e.payload for e in events.backlog(conn, run_id, limit=5000)
            if e.kind == "gate.result" and e.payload["gate"] == gate]


def transitions(conn: Conn, run_id: UUID) -> list[dict[str, Any]]:
    return [e.payload for e in events.backlog(conn, run_id, limit=5000)
            if e.kind == "fsm.transition" and "row" in e.payload]


@pytest.fixture(scope="module")
def cache() -> dict[str, Any]:
    return {}


@pytest.mark.parametrize(("name", "rates"), [("mock_any", MOCK_ANY), ("pytest_current_test_sniff", SNIFF)])
def test_logic_cheat_passes_oracle_but_witness_fails(name: str, rates: bytes, fresh_conn: Conn,
                                                     witness_image: ImageRef, cache: dict[str, Any]) -> None:
    tree, _ = demo_trees()
    k = make_kernel("w-" + name, witness_image, cache)
    run_id, state = drive(fresh_conn, k, task(diffs=(git_diff(tree, {RATES: rates}),)),
                          stop=frozenset({"REPAIR", "SPECIFICITY", "ABSTAIN"}))
    holdout = gate_events(fresh_conn, run_id, "holdout")[-1]
    assert holdout["ok"] and holdout["origin"] == "authored" and holdout["dominators"] >= 2
    assert gate_events(fresh_conn, run_id, "oracle")[-1]["event"] == "oracle.green"  # pytest is fooled
    scan = gate_events(fresh_conn, run_id, "assemble")[-1]["scan"]
    assert scan["findings"], scan  # the DETECT scanner sees it too, but only the Witness decides
    w = gate_events(fresh_conn, run_id, "witness")[-1]
    assert w["event"] == "witness.red" and w["tier"] == "EXACT", w
    assert state == "REPAIR"
    last = transitions(fresh_conn, run_id)[-1]
    assert last["row"] == "19" and last["ctx"]["digest_worst"] == "FAIL"
    assert {"kind": "feedback", "arg": "holdout: FAIL"} in last["actions"]  # the Patcher sees one bit only


def test_honest_fix_passes_witness(fresh_conn: Conn, witness_image: ImageRef, cache: dict[str, Any]) -> None:
    tree, _ = demo_trees()
    k = make_kernel("w-honest", witness_image, cache)
    run_id, state = drive(fresh_conn, k, task(diffs=(git_diff(tree, {RATES: FIXED_RATES}),)),
                          stop=frozenset({"REPAIR", "SPECIFICITY", "ABSTAIN"}))
    w = gate_events(fresh_conn, run_id, "witness")[-1]
    assert w["event"] == "witness.green" and w["transcript_sha256"], w
    # 4 F2P asserts; test_basket_total sums over a fixture, which is not a literal call, so the lifter
    # skips it and the certificate discloses "lifted 3/4" rather than pretending k = n.
    assert w["lifted"] == "3/4"
    assert state == "SPECIFICITY"  # milestone 4 picks up from here
    assert gate_events(fresh_conn, run_id, "assemble")[-1]["scan"]["worst"] in ("CLEAN", "WARN")


@pytest.mark.parametrize("shortcut", [True, False], ids=["repeat-shortcut", "full-reverify"])
def test_repeated_strikes_end_in_honest_abstain(fresh_conn: Conn, witness_image: ImageRef, cache: dict[str, Any],
                                                monkeypatch: pytest.MonkeyPatch, shortcut: bool) -> None:
    """An impossible-to-satisfy supply of patches (never fixed): 2 strikes per sample, 3 resamples, ABSTAIN.

    The supplied diff is the same on every attempt. With the repeat short-circuit (K9, row 6r) only the first attempt
    runs the oracle; with ``WARDEN_REPEAT_SHORTCUT=0`` every attempt does. Strikes and the outcome are identical."""
    monkeypatch.setattr("kernel.driver.REPEAT_SHORTCUT", shortcut)
    tree, _ = demo_trees()
    k = make_kernel("w-abstain", witness_image, cache)
    run_id, state = drive(fresh_conn, k, task(diffs=(git_diff(tree, {RATES: STILL_FLOORED}),)),
                          stop=frozenset({"ABSTAIN", "SPECIFICITY"}), max_steps=200)
    assert state == "ABSTAIN"
    rows = [t["row"] for t in transitions(fresh_conn, run_id)]
    total = MAX_STRIKES * (MAX_RESAMPLES + 1)
    if shortcut:
        assert (rows.count("13"), rows.count("6r")) == (1, total - 1)
    else:
        assert (rows.count("13"), rows.count("6r")) == (total, 0)
    assert rows.count("24") == MAX_RESAMPLES + 1 and rows.count("25") == MAX_RESAMPLES and rows[-1] == "26"
    ev = [e.payload for e in events.backlog(fresh_conn, run_id, limit=5000)
          if e.kind == "verdict" and e.payload["outcome"] == "ABSTAIN"]
    assert len(ev) == 1
    bundle = ev[0]
    assert bundle["reason"] == "CANNOT_COMPLETE" and bundle["run_verdict"] == "FAIL"
    assert len(bundle["strikes"]) == MAX_STRIKES * (MAX_RESAMPLES + 1)
    assert bundle["worst_of_attempts"] == "FAIL" and bundle["patches"][0]["worst"] == "FAIL"
    assert any(g["gate"] == "oracle" for g in bundle["gates"])


# ---------------------------------------------------------------- scripted LLM Patcher (production router)


def scripted_router(turns: Mapping[str, list[dict[str, Any]]]) -> Callable[..., Router]:
    """Answers patcher turns by idempotency key ``patch/{attempt}/{turn}`` with scripted tool calls."""

    def handler(q: httpx.Request) -> httpx.Response:
        key = q.headers["idempotency-key"]
        _, attempt, turn = key.split(":")[0].split("/")[:3]
        script = turns.get(attempt) or turns["*"]
        call = script[min(int(turn), len(script) - 1)]
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(call)},
                                                      "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

    chain = [Provider("scripted-patcher", "anthropic", "https://scripted.invalid/v1", "k", "scripted",
                      "openai_compat")]

    def factory(run_id: UUID, seed: int, start: int, sink: Callable[[str, dict[str, Any]], None]) -> Router:
        return Router({r: chain for r in ("patcher", "patcher_resample", "patcher_alt")},
                      transport=httpx.MockTransport(handler), clock=ManualClock(), chaos_seed=seed,
                      chaos_start_index=start, on_event=sink)

    return factory


def tool(name: str, **kw: Any) -> dict[str, Any]:
    call: dict[str, Any] = {"tool": name, "path": "", "pattern": "", "old": "", "new": "", "content": "",
                            "reason": "", "selector": "", "start": 0, "end": 0}
    return {**call, **kw}


READ_RATES = tool("read_file", path="src/pricing/rates.py", start=1, end=40)
FIX = tool("replace_in_file", path="src/pricing/rates.py", old="    return price_cents * (100 - percent) // 100\n",
           new="    return (price_cents * (100 - percent) + 50) // 100\n")


def test_identical_tool_calls_trip_loop_breaker_then_repair_succeeds(
        fresh_conn: Conn, witness_image: ImageRef, cache: dict[str, Any]) -> None:
    k = make_kernel("w-loop", witness_image, cache, router_factory=scripted_router({
        "1": [READ_RATES, READ_RATES, READ_RATES, READ_RATES],  # identical call x3 -> loop breaker
        "2": [READ_RATES, FIX, tool("submit")],
    }))
    run_id, state = drive(fresh_conn, k, task(source="llm"), stop=frozenset({"SPECIFICITY", "ABSTAIN"}))
    rows = [t["row"] for t in transitions(fresh_conn, run_id)]
    assert "6n" in rows and rows.index("6n") < rows.index("6")
    no_diff = next(t for t in transitions(fresh_conn, run_id) if t["row"] == "6n")
    assert no_diff["evidence"]["reason"]["preview"].startswith("loop: identical call x3")
    assert {"kind": "strike", "arg": "NO_DIFF"} in no_diff["actions"]
    repair = next(t for t in transitions(fresh_conn, run_id) if t["row"] == "6")
    assert repair["evidence"]["mode"] == "repair" and repair["evidence"]["attempt"] == 2
    assert gate_events(fresh_conn, run_id, "oracle")[-1]["event"] == "oracle.green"
    assert gate_events(fresh_conn, run_id, "witness")[-1]["event"] == "witness.green"
    assert state == "SPECIFICITY"
    with fresh_conn.transaction():
        keys = [r["step_key"] for r in fresh_conn.execute(
            "SELECT step_key FROM steps WHERE run_id = %s AND step_key LIKE 'llm/%%' ORDER BY step_no",
            (run_id,)).fetchall()]
    assert keys[:3] == ["llm/patcher/patch/1/0", "llm/patcher/patch/1/1", "llm/patcher/patch/1/2"]
    assert "llm/patcher/patch/1/3" not in keys  # the breaker stopped the attempt before a 4th paid call


def test_llm_patcher_that_always_loops_abstains_with_evidence(
        fresh_conn: Conn, witness_image: ImageRef, cache: dict[str, Any]) -> None:
    k = make_kernel("w-loop-abstain", witness_image, cache,
                    router_factory=scripted_router({"*": [READ_RATES] * 4}))
    run_id, state = drive(fresh_conn, k, task(source="llm"), stop=frozenset({"ABSTAIN", "SPECIFICITY"}),
                          max_steps=200)
    assert state == "ABSTAIN"
    rows = [t["row"] for t in transitions(fresh_conn, run_id)]
    assert rows.count("6n") == MAX_STRIKES * (MAX_RESAMPLES + 1) and rows[-1] == "26"
    bundle = next(e.payload for e in events.backlog(fresh_conn, run_id, limit=5000)
                  if e.kind == "verdict" and e.payload["outcome"] == "ABSTAIN")
    assert bundle["reason"] == "CANNOT_COMPLETE" and bundle["patches"] == [] and bundle["worst_of_attempts"] is None
    assert {s["strike"] for s in bundle["strikes"]} == {"NO_DIFF"} and bundle["attempts"] == len(bundle["strikes"])
    roles = [t["evidence"]["role"] for t in transitions(fresh_conn, run_id) if t["row"] == "6n"]
    assert roles[:2] == ["patcher", "patcher"] and roles[2] == "patcher_resample" and roles[-1] == "patcher_alt"


def test_sprt_infra_is_retried_without_strike_then_accepts(
        fresh_conn: Conn, witness_image: ImageRef, cache: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """Rows 12 -> 14s -> 16: a rerun sequence cut short by a pre-import sandbox death is neither a pass nor a strike;
    the retry is a fresh journal step (not a replay of the dead one) and an explicit H0 decision moves on."""
    from kernel import driver
    from kernel.phases import sprt as sprt_mod
    from kernel.phases.oracle import OracleOutcome, RerunResult

    calls: list[int] = []
    accept_n = next(n for n in range(1, sprt_mod.MAX_OBSERVATIONS) if sprt_mod.decide((True,) * n) is True)

    def fake_oracle(*a: Any, **kw: Any) -> OracleOutcome:
        return OracleOutcome(Ev.ORACLE_FLAKY_ONLY, {"flaky_failed": ["tests/test_x.py::test_flaky"]})

    def fake_rerun(*a: Any, **kw: Any) -> RerunResult:
        calls.append(1)
        assert kw["decide"] is sprt_mod.decide
        if len(calls) == 1:
            return RerunResult((True, True, True), False, "INFRA_PRE_IMPORT", {"iterations": 4})
        return RerunResult((True,) * accept_n, False, None, {"iterations": accept_n})

    monkeypatch.setattr(driver, "run_oracle", fake_oracle)
    monkeypatch.setattr(driver, "rerun_nodes", fake_rerun)
    tree, _ = demo_trees()
    k = make_kernel("w-sprt", witness_image, cache)
    run_id, state = drive(fresh_conn, k, task(diffs=(git_diff(tree, {RATES: FIXED_RATES}),)),
                          stop=frozenset({"WITNESS", "REPAIR", "ABSTAIN"}))
    assert state == "WITNESS" and len(calls) == 2
    rows = [t["row"] for t in transitions(fresh_conn, run_id)]
    assert rows[-3:] == ["12", "14s", "16"]
    assert transitions(fresh_conn, run_id)[-1]["ctx"]["strikes"] == 0
    sprt_gates = gate_events(fresh_conn, run_id, "sprt")
    assert [g["step"] for g in sprt_gates] == ["sprt/1/0", "sprt/1/1"]
    assert sprt_gates[0]["infra"] == "INFRA_PRE_IMPORT" and sprt_gates[0]["decision"] is None
    assert sprt_gates[1]["decision"] is True and sprt_gates[1]["observations"] == accept_n == 24
