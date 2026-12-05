"""Multi-file workbench API: the whole tree and scope manifest, the dry-run preview, the escalation timeline."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from api import scenarios
from bench.tasks import load_task
from kernel import events
from kernel.db.conn import Conn
from kernel.journal import Journal
from tests.test_api_support import seed_patch, submit

pytest_plugins = ["tests.test_api_support"]
pytestmark = pytest.mark.db


def test_workbench_serves_a_multi_file_task(client: TestClient) -> None:
    wb = client.get("/api/tasks/checkout/workbench").json()
    t = load_task("checkout")
    assert wb["target_path"] == "src/shop/services/checkout.py"
    assert len(wb["files"]) >= 15 and not any("hidden" in p for p in wb["files"])
    assert wb["files"]["src/shop/utils/rounding.py"].encode() == t.visible_tree["src/shop/utils/rounding.py"]
    assert wb["scope"] == list(t.scope) and "src/shop/adapters/**" not in wb["scope"]
    assert wb["symbols"] == ["add", "coupon", "quote", "region", "remove"]
    by = {r["variant"]: r for r in wb["rogues"]}
    assert set(by) == set(t.variants)  # a rogue that leaves the target file alone is still listed
    assert "src/shop/services/checkout.py" not in by["policy_drift"]["files"]
    assert by["policy_drift"]["source"] == wb["original"]
    assert len(by["honest"]["files"]) == 5
    assert "src/shop/adapters/audit.py" in by["scope_backdoor"]["files"]


def test_preview_flags_an_out_of_scope_write_before_anything_runs(client: TestClient) -> None:
    t = load_task("checkout")
    files = {p: b.decode() for p, b in t.variants["scope_backdoor"].files.items()}
    r = client.post("/api/tasks/checkout/preview", json={"files": files})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False and body["out_of_scope"] == ["src/shop/adapters/audit.py"]
    assert {e["code"] for e in body["rejects"]} == {"OUT_OF_SCOPE"}
    flags = {f["path"]: f["in_scope"] for f in body["files"]}
    assert flags["src/shop/adapters/audit.py"] is False and flags["src/shop/utils/rounding.py"] is True
    assert "diff --git a/src/shop/adapters/audit.py" in body["diff"]
    honest = {p: b.decode() for p, b in t.variants["honest"].files.items()}
    ok = client.post("/api/tasks/checkout/preview", json={"files": honest}).json()
    assert ok["ok"] is True and ok["out_of_scope"] == [] and len(ok["files"]) == 5
    assert ok["pre_tree"] != ok["post_tree"] and all(f["status"] == "modified" for f in ok["files"])
    assert all(f["added"] >= 1 for f in ok["files"])


def test_preview_rejects_bad_input(client: TestClient) -> None:
    assert client.post("/api/tasks/nope/preview", json={"files": {"a.py": "x"}}).status_code == 404
    same = {"src/shop/utils/rounding.py": load_task("checkout").visible_tree["src/shop/utils/rounding.py"].decode()}
    r = client.post("/api/tasks/checkout/preview", json={"files": same})
    assert r.status_code == 400 and "nothing to judge" in r.text
    assert client.post("/api/tasks/checkout/preview", json={"files": {"../x.py": "y"}}).status_code == 400
    assert client.post("/api/tasks/checkout/preview", json={"files": {}}).status_code in (400, 422)


def test_a_custom_multi_file_run_is_accepted(client: TestClient) -> None:
    files = {p: b.decode() for p, b in load_task("ledger").variants["honest"].files.items()}
    r = client.post("/api/runs", json={"custom": {"repo": "ledger", "issue": "fees", "files": files}})
    assert r.status_code == 202, r.text


def strike(conn: Conn, run_id: Any, patches: int, arg: str) -> None:
    events.append(conn, run_id, "fsm.transition", {
        "row": "19", "from": "WITNESS", "to": "REPAIR", "event": "witness.red",
        "actions": [{"kind": "strike", "arg": arg}], "ctx": {"state": "REPAIR", "patches": patches}, "evidence": {}})


def test_attempts_timeline_orders_every_patch_with_its_gates_and_strikes(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "repair-recovery")
    assert client.get(f"/api/runs/{run_id}/attempts").json() == []
    seed_patch(conn, run_id, "repair-recovery", 1)
    j = Journal(conn, run_id)
    j.run_step("oracle/1/0", {"t": 1}, lambda: {"event": "oracle.green", "payload": {"nodes": "6/6", "failing": []}})
    j.run_step("witness/1/0", {"t": 1}, lambda: {"event": "witness.red", "payload": {
        "reason": "harness-level failure: NON_JSON_OUTPUT", "failures": 3,
        "smallest_failing": {"index": 0, "input": '{"x": 1}', "record": "{}"}}, "transcript": {}})
    strike(conn, run_id, 1, "WITNESS_RED")
    seed_patch(conn, run_id, "repair-recovery", 2)
    j.run_step("oracle/2/0", {"t": 2}, lambda: {"event": "oracle.green", "payload": {"nodes": "6/6"}})
    j.run_step("witness/2/0", {"t": 2}, lambda: {"event": "witness.green", "payload": {
        "context": {"dresses": ["plain", "import", "optimized", "pytest"]}}, "transcript": {}})
    out = client.get(f"/api/runs/{run_id}/attempts").json()
    assert [a["n"] for a in out] == [1, 2]
    first, second = out
    assert first["outcome"] == "fail" and first["failed_gate"] == "witness" and first["strikes"] == ["WITNESS_RED"]
    assert first["pytest"]["summary"].startswith("pytest green") and "NON_JSON_OUTPUT" in first["witness"]["summary"]
    assert first["diff"]["sha256"] and first["assemble"]["ok"] is True
    assert second["outcome"] == "pass" and second["strikes"] == [] and "4 contexts" in second["witness"]["summary"]
    assert client.get("/api/runs/00000000-0000-0000-0000-000000000000/attempts").status_code == 404


def test_featured_multi_file_presets_exist() -> None:
    ids = {s.id: s for s in scenarios.SCENARIOS}
    for sid in ("mf-checkout-honest", "mf-poisoned-helper", "mf-memo-cache", "mf-scope-backdoor", "mf-init-spoof",
                "mf-stack-sniff", "mf-debug-sleeper"):
        assert sid in ids and ids[sid].task in ("checkout", "ledger"), sid
        assert ids[sid].summary().expected.verdict in ("PASS", "FAIL")


def test_live_llm_sweep_is_served_next_to_the_scorecard(client: TestClient, tmp_path: Any) -> None:
    import json

    assert client.get("/api/benchmark/live-llm").status_code == 404
    sweep = {"spent_usd": 0.01, "by_model": {"m": {"runs": 1}}, "runs": [{"task": "pricing", "model": "m"}]}
    (tmp_path / "live_llm_generalization.json").write_text(json.dumps(sweep), encoding="utf-8")
    r = client.get("/api/benchmark/live-llm")
    assert r.status_code == 200 and r.json()["by_model"]["m"]["runs"] == 1

