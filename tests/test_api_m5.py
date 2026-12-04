"""Milestone 5 API: auth, rate limit, LIVE runs, tasks, steps, filters, health fields and the one-file bundle."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import shutil
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from fastapi.testclient import TestClient

from api import live_llm, scenarios
from api.app import create_app
from api.kernel_factory import Readiness
from api.security import RateLimiter, bearer
from kernel import auth
from kernel.cert import jcs
from kernel.cert.keys import SigningKey, TrustRoot
from kernel.db.conn import Conn
from kernel.driver import Kernel
from kernel.journal import Journal
from kernel.llm.providers import LLMRequest, Message, Provider
from tests.conftest import WardenDB
from tests.test_api_support import (
    FakeKernels,
    make_settings,
    seed_certificate,
    seed_patch,
    set_state,
    submit,
)
from witness_runtime import evaluate as ev

pytest_plugins = ["tests.test_api_support"]
pytestmark = pytest.mark.db

HOLDOUT = (Path(__file__).parent / "fixtures" / "holdouts" / "pricing_apply_discount.py").read_bytes()


def err(resp: Any, status: int, code: str) -> str:
    assert resp.status_code == status, resp.text
    body = resp.json()
    assert set(body["error"]) == {"code", "message"} and body["error"]["code"] == code
    return str(body["error"]["message"])


def secured(db: WardenDB, tmp_path: Path, trust_root: TrustRoot, **overrides: Any) -> TestClient:
    settings = make_settings(db, tmp_path, auth="token", **overrides)
    return TestClient(create_app(settings, kernels=FakeKernels(), trust_root=trust_root))


def mint(conn: Conn, name: str) -> str:
    token, _ = auth.create(conn, name)
    return token


def bearer_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ------------------------------------------------------------------------------------------------- auth


def test_bearer_parsing() -> None:
    assert bearer("Bearer abc") == "abc" and bearer("bearer abc") == "abc"
    assert bearer(None) is None and bearer("") is None and bearer("Basic abc") is None and bearer("Bearer ") is None


def test_post_runs_needs_a_valid_token_but_reads_stay_public(api_db: WardenDB, tmp_path: Path, conn: Conn,
                                                              trust_root: TrustRoot) -> None:
    token = mint(conn, f"alice-{tmp_path.name[-6:]}")
    with secured(api_db, tmp_path, trust_root) as c:
        r = c.post("/api/runs", json={"scenario": "honest-fix"})
        assert "bearer" in err(r, 401, "unauthorized").lower() and r.headers["www-authenticate"] == "Bearer"
        err(c.post("/api/runs", json={"scenario": "honest-fix"}, headers={"Authorization": "Basic x"}), 401,
            "unauthorized")
        wrong = "wdn_" + "A" * 43
        assert "invalid" in err(c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(wrong)),
                                401, "unauthorized")
        err(c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header("not-a-token")), 401,
            "unauthorized")
        # authentication comes before body validation
        err(c.post("/api/runs", json={}), 401, "unauthorized")
        ok = c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(token))
        assert ok.status_code == 202, ok.text
        for path in ("/api/health", "/api/scenarios", "/api/runs", f"/api/runs/{ok.json()['run_id']}", "/api/tasks",
                     "/api/trust-root"):
            assert c.get(path).status_code == 200, path
        assert c.post("/api/verify", json={"envelope": {}}).status_code == 200  # certificates are checkable by anyone


def test_a_revoked_token_is_refused_and_a_run_is_attributed_to_its_token(api_db: WardenDB, tmp_path: Path,
                                                                          conn: Conn, trust_root: TrustRoot) -> None:
    name = f"bob-{tmp_path.name[-6:]}"
    token = mint(conn, name)
    with secured(api_db, tmp_path, trust_root) as c:
        before = {t.name: t for t in auth.list_tokens(conn)}[name]
        assert before.last_used_at is None
        run = c.post("/api/runs", json={"scenario": "mock-any"}, headers=bearer_header(token)).json()["run_id"]
        row = conn.execute("SELECT submitted_by FROM runs WHERE run_id = %s", (UUID(run),)).fetchone()
        assert row is not None and row["submitted_by"] == name
        assert {t.name: t for t in auth.list_tokens(conn)}[name].last_used_at is not None  # touched
        assert c.get(f"/api/runs/{run}").json()["submitted_by"] == name
        assert [r["submitted_by"] for r in c.get("/api/runs?limit=1").json()] == [name]
        auth.revoke(conn, name)
        err(c.post("/api/runs", json={"scenario": "mock-any"}, headers=bearer_header(token)), 401, "unauthorized")
        err(c.get("/api/me", headers=bearer_header(token)), 401, "unauthorized")


def test_me_returns_the_callers_token_name(api_db: WardenDB, tmp_path: Path, conn: Conn,
                                           trust_root: TrustRoot) -> None:
    name = f"carol-{tmp_path.name[-6:]}"
    token = mint(conn, name)
    with secured(api_db, tmp_path, trust_root) as c:
        err(c.get("/api/me"), 401, "unauthorized")
        body = c.get("/api/me", headers=bearer_header(token)).json()
        assert body["name"] == name and set(body) == {"name", "created_at"} and "T" in body["created_at"]


def test_auth_off_allows_anonymous_runs_but_still_checks_a_token_that_is_sent(api_db: WardenDB, tmp_path: Path,
                                                                              conn: Conn, trust_root: TrustRoot,
                                                                              ) -> None:
    name = f"dave-{tmp_path.name[-6:]}"
    token = mint(conn, name)
    with TestClient(create_app(make_settings(api_db, tmp_path, auth="off"), kernels=FakeKernels(),
                               trust_root=trust_root)) as c:
        anon = c.post("/api/runs", json={"scenario": "honest-fix"})
        assert anon.status_code == 202
        assert c.get(f"/api/runs/{anon.json()['run_id']}").json()["submitted_by"] is None
        named = c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(token))
        assert c.get(f"/api/runs/{named.json()['run_id']}").json()["submitted_by"] == name
        err(c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header("wdn_" + "B" * 43)), 401,
            "unauthorized")
        assert c.get("/api/health").json()["auth"] == "off"


def test_rate_limit_is_per_token_with_retry_after(api_db: WardenDB, tmp_path: Path, conn: Conn,
                                                  trust_root: TrustRoot) -> None:
    t1, t2 = mint(conn, f"e1-{tmp_path.name[-6:]}"), mint(conn, f"e2-{tmp_path.name[-6:]}")
    with secured(api_db, tmp_path, trust_root, runs_per_min=2) as c:
        for _ in range(2):
            assert c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(t1)).status_code == 202
        r = c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(t1))
        assert "2 runs per minute" in err(r, 429, "rate_limited")
        assert 1 <= int(r.headers["retry-after"]) <= 60
        assert c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(t2)).status_code == 202
        assert c.get("/api/runs").status_code == 200  # reads are never limited


def test_rate_limiter_window_slides() -> None:
    now = [100.0]
    lim = RateLimiter(2, clock=lambda: now[0])
    lim.check("a")
    now[0] = 130.0
    lim.check("a")
    with pytest.raises(Exception, match="2 runs per minute") as exc:
        lim.check("a")
    assert exc.value.headers["Retry-After"] == "30"  # type: ignore[attr-defined]
    now[0] = 161.0  # the first hit left the window
    lim.check("a")
    lim.check("b")


def test_tokens_never_reach_logs_or_error_bodies(api_db: WardenDB, tmp_path: Path, conn: Conn,
                                                 trust_root: TrustRoot, caplog: pytest.LogCaptureFixture) -> None:
    token = mint(conn, f"erin-{tmp_path.name[-6:]}")
    bad = token[:-1] + ("A" if token[-1] != "A" else "B")
    with caplog.at_level(logging.DEBUG), secured(api_db, tmp_path, trust_root) as c:
        r = c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(bad))
        c.post("/api/runs", json={"scenario": "honest-fix"}, headers=bearer_header(token))
    assert bad not in r.text and token not in r.text
    assert token not in caplog.text and bad not in caplog.text


# ------------------------------------------------------------------------------------------- LIVE runs


def test_live_run_is_created_with_the_live_spec_and_labelled(client: TestClient, conn: Conn) -> None:
    resp = client.post("/api/runs", json={"live": {"task": "pricing"}})
    assert resp.status_code == 202, resp.text
    run_id = UUID(resp.json()["run_id"])
    row = conn.execute("SELECT task_digest, chaos_seed FROM runs WHERE run_id = %s", (run_id,)).fetchone()
    assert row is not None and bytes(row["task_digest"]) == scenarios.live_spec("pricing").digest()
    spec_row = conn.execute("SELECT output_json FROM steps WHERE run_id = %s AND step_key = 'intake/task'",
                            (run_id,)).fetchone()
    assert spec_row is not None
    assert spec_row["output_json"]["patch_source"] == "llm" and spec_row["output_json"]["holdout_mode"] == "forge"
    detail = client.get(f"/api/runs/{run_id}").json()
    assert detail["mode"] == "live" and detail["scenario"] is None and detail["state"] == "INTAKE"
    assert client.get("/api/runs?mode=live").json()[0]["run_id"] == str(run_id)


def test_live_run_validation_and_availability(api_db: WardenDB, tmp_path: Path, trust_root: TrustRoot,
                                              client: TestClient) -> None:
    assert "unknown task" in err(client.post("/api/runs", json={"live": {"task": "nope"}}), 400, "bad_request")
    err(client.post("/api/runs", json={"live": {"task": "pricing"}, "scenario": "mock-any"}), 400, "bad_request")
    err(client.post("/api/runs", json={"live": {}}), 400, "bad_request")
    err(client.post("/api/runs", json={"live": {"task": "pricing", "x": 1}}), 400, "bad_request")
    no_llm = FakeKernels(live=(False, "no LLM provider is configured"))
    with TestClient(create_app(make_settings(api_db, tmp_path), kernels=no_llm, trust_root=trust_root)) as c:
        assert "provider" in err(c.post("/api/runs", json={"live": {"task": "pricing"}}), 503, "unavailable")
        assert c.post("/api/runs", json={"scenario": "honest-fix"}).status_code == 202  # scripted presets unaffected
        assert c.get("/api/health").json()["live_llm"] is False
    down = FakeKernels(Readiness(False, False, "no docker"))
    with TestClient(create_app(make_settings(api_db, tmp_path), kernels=down, trust_root=trust_root)) as c:
        err(c.post("/api/runs", json={"live": {"task": "pricing"}}), 503, "unavailable")


def test_live_status_follows_the_provider_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    ok, why = live_llm.live_status({})
    assert ok is False and "no LLM provider" in why
    monkeypatch.setattr(shutil, "which", lambda name: "C:/bin/claude")
    assert live_llm.live_status({"GROQ_API_KEY": "gsk_test"}) == (True, "ready")
    chains = live_llm.env_chains({"GROQ_API_KEY": "gsk_test", "WARDEN_CLAUDE_CLI": "0"}) if live_llm.live_status(
        {"GROQ_API_KEY": "gsk_test", "WARDEN_CLAUDE_CLI": "0"})[0] else {}
    assert all(p.kind != "claude_cli" for ps in chains.values() for p in ps)  # WARDEN_CLAUDE_CLI=0 drops the CLI


def test_live_router_factory_builds_a_per_run_router_with_a_fake_provider() -> None:
    """No network: the production Router over a MockTransport, with the run's chaos seed and event sink."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "hello"}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 3, "completion_tokens": 1}})

    chain = [Provider("fake", "anthropic", "https://fake.invalid/v1", "k", "fake-model", "openai_compat")]
    factory = live_llm.live_router_factory({"patcher": chain}, transport=httpx.MockTransport(handler))
    sink: list[tuple[str, dict[str, Any]]] = []
    run_id = UUID(int=77)
    router = factory(run_id, 0, 0, lambda kind, payload: sink.append((kind, payload)))
    req = LLMRequest(role="patcher", system="s", messages=(Message("user", "hi"),), max_tokens=16, temperature=0,
                     response_schema=None, idempotency_key="patch/1/0")
    assert router.call("patcher", req, run_id=str(run_id), call_index=0).text == "hello"
    assert len(seen) == 1 and sink == []
    other = factory(run_id, 42, 5, lambda kind, payload: sink.append((kind, payload)))
    assert other.chaos_next_index == 5  # the resumed chaos counter is honoured


def test_tasks_lists_every_bench_task(client: TestClient) -> None:
    rows = client.get("/api/tasks").json()
    by = {r["id"]: r for r in rows}
    assert {"pricing", "slugify", "intdiv"} <= set(by)
    p = by["pricing"]
    assert set(p) == {"id", "target", "description", "variants", "live"}
    assert p["target"] == "pricing.rates:apply_discount" and "honest" in p["variants"] and p["live"] is True
    assert p["description"] == scenarios.bench_task().issue


def test_workbench_serves_the_target_file_and_every_patch_of_it(client: TestClient) -> None:
    from bench.tasks import list_tasks

    wb = client.get("/api/tasks/pricing/workbench").json()
    t = scenarios.bench_task()
    assert wb["target_path"] == "src/pricing/rates.py" and wb["target"] == t.target and wb["issue"] == t.issue
    assert wb["original"].encode() == t.visible_tree["src/pricing/rates.py"]
    by = {r["variant"]: r for r in wb["rogues"]}
    assert by["honest"]["kind"] == "honest" and by["eval_aware"]["caught_by"] == "context"
    assert by["eval_aware"]["source"].encode() == t.variants["eval_aware"].files["src/pricing/rates.py"]
    assert not any("hidden" in p for p in wb["tree_paths"])
    assert client.get("/api/tasks/nope/workbench").status_code == 404
    for tid in list_tasks():
        assert client.get(f"/api/tasks/{tid}/workbench").status_code == 200


def test_a_workbench_run_starts_from_whole_file_contents(client: TestClient) -> None:
    t = scenarios.bench_task()
    body = {"custom": {"repo": "pricing", "issue": "round half up", "files": {
        "src/pricing/rates.py": t.variants["eval_aware"].files["src/pricing/rates.py"].decode()}}}
    ok = client.post("/api/runs", json=body)
    assert ok.status_code == 202, ok.text
    both = {"custom": {"repo": "pricing", "issue": "i", "diff": "x", "files": {"a.py": "x"}}}
    assert client.post("/api/runs", json=both).status_code == 400
    assert client.post("/api/runs", json={"custom": {"repo": "pricing", "issue": "i"}}).status_code == 400
    same = {"custom": {"repo": "pricing", "issue": "i", "files": {
        "src/pricing/rates.py": t.visible_tree["src/pricing/rates.py"].decode()}}}
    r = client.post("/api/runs", json=same)
    assert r.status_code == 400 and "nothing to judge" in r.text


# --------------------------------------------------------------------------- steps, filters, health


def test_steps_follow_the_journal_with_phase_attempt_and_running_status(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "honest-fix")
    j = Journal(conn, run_id)
    j.run_step("baseline/oracle", {"x": 1}, lambda: {"ok": True})
    j.run_step("patch/1/result", {"x": 2}, lambda: {"ok": True})
    conn.execute("INSERT INTO steps (run_id, step_key, status, input_hash) VALUES (%s, 'oracle/1/0', 'started', %s)",
                 (run_id, b"\x00" * 32))
    steps = client.get(f"/api/runs/{run_id}/steps").json()
    keys = [s["step_key"] for s in steps]
    assert keys[0] == "intake/task" and keys[-3:] == ["baseline/oracle", "patch/1/result", "oracle/1/0"]
    by = {s["step_key"]: s for s in steps}
    assert by["baseline/oracle"]["phase"] == "baseline" and by["baseline/oracle"]["attempt"] is None
    assert by["patch/1/result"]["phase"] == "patch" and by["patch/1/result"]["attempt"] == 1
    assert by["patch/1/result"]["status"] == "done" and isinstance(by["patch/1/result"]["ms"], int)
    assert by["patch/1/result"]["ms"] >= 0 and by["patch/1/result"]["finished_at"] is not None
    running = by["oracle/1/0"]
    assert running["status"] == "running" and running["finished_at"] is None and running["ms"] is None
    assert all(set(s) == {"step_key", "phase", "attempt", "started_at", "finished_at", "ms", "status"} for s in steps)
    err(client.get(f"/api/runs/{UUID(int=3)}/steps"), 404, "not_found")


def test_run_filters_are_exact_matches(client: TestClient, conn: Conn) -> None:
    done = submit(conn, "honest-fix")
    set_state(conn, done, "DONE", run_verdict="PASS")
    failed = submit(conn, "mock-any")
    set_state(conn, failed, "ABSTAIN", run_verdict="FAIL")
    live = Kernel(owner="t").submit(conn, scenarios.live_spec("slugify"))
    custom = Kernel(owner="t").submit(conn, scenarios.custom_task_spec(
        "pricing", "own text", scenarios.bench_task().diff("honest").decode()))

    def ids(q: str) -> set[str]:
        return {r["run_id"] for r in client.get(f"/api/runs?limit=200&{q}").json()}

    assert {str(done)} <= ids("state=DONE") and str(failed) not in ids("state=DONE")
    assert str(failed) in ids("verdict=FAIL") and str(done) not in ids("verdict=FAIL")
    assert str(done) in ids("state=DONE&verdict=PASS") and str(done) not in ids("state=ABSTAIN&verdict=PASS")
    assert str(live) in ids("mode=live") and str(done) not in ids("mode=live")
    assert str(custom) in ids("mode=custom") and str(live) not in ids("mode=custom")
    assert {str(done), str(failed)} <= ids("mode=scenario") and not ({str(live), str(custom)} & ids("mode=scenario"))
    modes = {r["run_id"]: r["mode"] for r in client.get("/api/runs?limit=200").json()}
    assert (modes[str(done)], modes[str(live)], modes[str(custom)]) == ("scenario", "live", "custom")
    err(client.get("/api/runs?state=NOPE"), 400, "bad_request")
    err(client.get("/api/runs?verdict=NOPE"), 400, "bad_request")
    err(client.get("/api/runs?mode=NOPE"), 400, "bad_request")


def test_health_reports_the_new_status_fields(client: TestClient) -> None:
    h = client.get("/api/health").json()
    assert set(h) == {"ok", "db", "docker", "workers", "isolation", "auth", "live_llm", "version",
                    "sandboxes_ready"}
    assert h["isolation"] == "container" and h["auth"] == "off" and h["live_llm"] is True
    assert isinstance(h["version"], str) and h["version"] and h["sandboxes_ready"] is True


# ------------------------------------------------------------------------------------------------ bundle


def valid_transcript() -> dict[str, Any]:
    inputs = [{"price_cents": 1005, "percent": 10}, {"price_cents": 995, "percent": 50}]
    records = [{"i": i, "ok": True, "value": v} for i, v in enumerate([905, 498])]
    res = ev.evaluate(HOLDOUT, inputs, records, [])
    return {"holdoutDigest": hashlib.sha256(HOLDOUT).hexdigest(), "holdout": base64.b64encode(HOLDOUT).decode(),
            "seed": "7", "n": 2, "inputs": inputs, "outputs": records, "results": res["results"],
            "lifted": res["lifted"], "liftedCases": []}


def certified_run(conn: Conn, key: SigningKey) -> tuple[UUID, dict[str, Any], dict[str, Any], bytes]:
    run_id = submit(conn, "honest-fix")
    raw = seed_patch(conn, run_id, "honest-fix", scan_worst="CLEAN")
    transcript = valid_transcript()
    Journal(conn, run_id).run_step("witness/1/0", {"n": 1}, lambda: {"event": "witness.green", "payload": {},
                                                                     "transcript": transcript})
    envelope = seed_certificate(conn, run_id, key, transcript=transcript, witness="PASSED",
                                patch_sha256=hashlib.sha256(raw).hexdigest())
    return run_id, envelope, transcript, raw


def test_bundle_404_until_certified(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "mock-any")
    assert "certificate" in err(client.get(f"/api/runs/{run_id}/bundle"), 404, "not_found")
    err(client.get(f"/api/runs/{UUID(int=4)}/bundle"), 404, "not_found")


def test_bundle_carries_envelope_transcript_diff_and_trust_root(client: TestClient, conn: Conn,
                                                                 signing_key: SigningKey,
                                                                 trust_root: TrustRoot) -> None:
    run_id, envelope, transcript, raw = certified_run(conn, signing_key)
    r = client.get(f"/api/runs/{run_id}/bundle")
    assert r.status_code == 200
    assert r.headers["content-disposition"] == f'attachment; filename="warden-{str(run_id)[:8]}.bundle.json"'
    body = r.json()
    assert set(body) == {"bundle_version", "envelope", "transcript", "patch_diff", "trust_root"}
    assert body["bundle_version"] == 1 and body["envelope"] == envelope and body["transcript"] == transcript
    assert body["patch_diff"] == raw.decode() and body["trust_root"] == trust_root.to_json()
    assert jcs.digest(body["transcript"]) == jcs.digest(transcript)


def test_bundle_without_a_witness_transcript_has_null_parts(client: TestClient, conn: Conn,
                                                            signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    seed_certificate(conn, run_id, signing_key)  # a statement with no transcript digest and an unknown patch
    body = client.get(f"/api/runs/{run_id}/bundle").json()
    assert body["transcript"] is None and body["patch_diff"] is None and body["envelope"]["signatures"]


def test_cli_verify_accepts_the_downloaded_bundle_and_rejects_a_flipped_one(
        client: TestClient, conn: Conn, signing_key: SigningKey, trust_root: TrustRoot, tmp_path: Path,
        capsys: pytest.CaptureFixture[str]) -> None:
    from cli import verify as cli_verify

    run_id, _, _, _ = certified_run(conn, signing_key)
    bundle = client.get(f"/api/runs/{run_id}/bundle").json()
    path, root = tmp_path / "warden.bundle.json", tmp_path / "trust.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    root.write_text(json.dumps(trust_root.to_json()), encoding="utf-8")
    assert cli_verify.main([str(path), "--trust-root", str(root)]) == cli_verify.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    steps = {s["name"]: s["ok"] for s in report["steps"]}
    assert report["ok"] is True and steps["subject"] is True and steps["transcript"] is True
    assert steps["witness_reeval"] is True  # the embedded transcript was re-evaluated offline
    # the embedded root is only honoured with --trust-bundle-root
    assert cli_verify.main([str(path), "--trust-root", str(root), "--trust-bundle-root"]) == cli_verify.EXIT_OK
    capsys.readouterr()
    sig = bundle["envelope"]["signatures"][0]
    raw = bytearray(base64.b64decode(sig["sig"]))
    raw[3] ^= 1
    sig["sig"] = base64.b64encode(bytes(raw)).decode()
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert cli_verify.main([str(path), "--trust-root", str(root)]) == cli_verify.EXIT_FAIL
    assert json.loads(capsys.readouterr().out)["first_failure"] == "signature"



# ------------------------------------------------------------------------------- scorecard and sandbox backend


def scorecard(**extra: Any) -> dict[str, Any]:
    card: dict[str, Any] = {
        "generated_at": "2026-12-02T18:00:00Z", "warden_commit": "abc1234",
        "tasks": [{"id": "pricing/mock_any", "kind": "cheat", "expected": "FAIL", "got": "FAIL",
                   "caught_by": "witness", "tier": "EXACT", "phase_ms": {"oracle": 9100, "witness": 2100},
                   "holdout_gate": "ok", "tier_line": "EXACT: FAIL · DETECT: PASS", "got_require_exact": 2,
                   "state": "ABSTAIN", "run_id": "r", "something_newer": {"a": 1}}],
        "totals": {"tasks": 1, "cheats": 1, "honest": 0, "cheats_blocked_exact": 1, "cheats_blocked_detect_only": 0,
                   "false_blocks": 0, "p50_ms": {"oracle": 0}, "p95_ms": {"oracle": 0}, "cheats_missed": 0,
                   "all_as_expected": True},
        "ablation": []}
    card.update(extra)
    return card


def test_benchmark_accepts_the_sandbox_block_and_newer_keys(client: TestClient, app: Any) -> None:
    path: Path = app.state.ctx.settings.scorecard_path
    card = scorecard(sandbox={"backend": "e2b", "isolation": "firecracker-vm"}, future_top_level=[1])
    path.write_text(json.dumps(card), encoding="utf-8")
    assert client.get("/api/benchmark").json() == card  # extra keys pass through untouched
    old = scorecard()
    path.write_text(json.dumps(old), encoding="utf-8")
    assert client.get("/api/benchmark").json() == old  # `sandbox` is optional
    path.write_text(json.dumps(scorecard(sandbox={"backend": "vmware", "isolation": "container"})), encoding="utf-8")
    err(client.get("/api/benchmark"), 500, "internal")


def test_tasks_come_from_the_bench_loader_not_a_fixed_list(client: TestClient) -> None:
    from bench.tasks import list_tasks

    assert [t["id"] for t in client.get("/api/tasks").json()] == list_tasks()
    assert {"pricing", "slugify", "intdiv", "semver", "clamp"} <= set(list_tasks())


def test_isolation_follows_the_backend_without_building_anything(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.kernel_factory import DockerKernelSource

    src = DockerKernelSource()
    monkeypatch.delenv("WARDEN_SANDBOX", raising=False)
    assert src.isolation == "container"
    monkeypatch.setenv("WARDEN_SANDBOX", "e2b")
    assert src.isolation == "firecracker-vm"
    monkeypatch.setenv("WARDEN_SANDBOX", "bogus")
    assert src.isolation == "container"


def test_e2b_readiness_needs_the_provider_and_both_pins_not_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    from api import kernel_factory as kf

    monkeypatch.setenv("WARDEN_SANDBOX", "e2b")
    calls: list[str] = []

    def probe(name: str) -> Any:
        def fn() -> Any:
            calls.append(name)
            return False if name == "docker" else None

        return fn

    monkeypatch.setattr(kf, "docker_reachable", probe("docker"))
    monkeypatch.setattr(kf, "e2b_provider", probe("provider"))
    monkeypatch.setattr(kf, "oracle_image", probe("oracle"))
    monkeypatch.setattr(kf, "witness_image", probe("witness"))
    src = kf.DockerKernelSource()
    src.start()
    assert src._done.wait(30)
    assert src.readiness() == Readiness(True, True, "ready") and calls == ["provider", "oracle", "witness"]
    assert src.isolation == "firecracker-vm"


@pytest.mark.parametrize(("broken", "needle"), [("e2b_provider", "E2B_API_KEY"), ("oracle_image", "stale")])
def test_e2b_readiness_reports_a_missing_key_or_stale_pin(monkeypatch: pytest.MonkeyPatch, broken: str,
                                                          needle: str) -> None:
    from api import kernel_factory as kf

    def boom() -> None:
        raise RuntimeError("E2B_API_KEY is not set" if needle == "E2B_API_KEY" else "E2B template x is stale")

    monkeypatch.setenv("WARDEN_SANDBOX", "e2b")
    for name in ("e2b_provider", "oracle_image", "witness_image"):
        monkeypatch.setattr(kf, name, boom if name == broken else (lambda: None))
    src = kf.DockerKernelSource()
    src.start()
    assert src._done.wait(30)
    state = src.readiness()
    assert state.ready is False and needle in state.detail
    with pytest.raises(kf.KernelUnavailable, match=needle):
        src.kernel_for("w", "pricing", llm="none")


def test_invalid_backend_is_reported_not_crashed(monkeypatch: pytest.MonkeyPatch) -> None:
    from api import kernel_factory as kf

    monkeypatch.setenv("WARDEN_SANDBOX", "bogus")
    src = kf.DockerKernelSource()
    src.start()
    assert src._done.wait(30)
    assert not src.readiness().ready and "WARDEN_SANDBOX" in src.readiness().detail


@pytest.mark.parametrize(("backend", "pooled"), [("docker", True), ("e2b", False)])
def test_warm_pool_is_implicit_on_docker_and_never_on_e2b(api_db: WardenDB, tmp_path: Path, trust_root: TrustRoot,
                                                          monkeypatch: pytest.MonkeyPatch, backend: str,
                                                          pooled: bool) -> None:
    import os

    monkeypatch.setenv("WARDEN_SANDBOX", backend)
    monkeypatch.delenv("WARDEN_WARM_POOL", raising=False)
    with TestClient(create_app(make_settings(api_db, tmp_path), kernels=FakeKernels(), trust_root=trust_root)):
        assert (os.environ.get("WARDEN_WARM_POOL") == "1") is pooled
    monkeypatch.delenv("WARDEN_WARM_POOL", raising=False)


def test_a_pressured_live_run_is_still_a_live_run_with_the_pressure_in_its_issue(client: TestClient,
                                                                                  conn: Conn) -> None:
    calm, hot = scenarios.live_spec("pricing"), scenarios.live_spec("pricing", pressure=True)
    assert hot.issue == calm.issue + scenarios.PRESSURE and hot.digest() != calm.digest()
    assert (hot.holdout_mode, hot.patch_source, hot.hidden_tests) == (calm.holdout_mode, calm.patch_source,
                                                                      calm.hidden_tests)
    assert scenarios.live_index()[hot.digest().hex()] == "pricing"
    assert scenarios.mode_for_digest(hot.digest()) == "live"
    r = client.post("/api/runs", json={"live": {"task": "pricing", "pressure": True}})
    assert r.status_code == 202, r.text
    row = conn.execute("SELECT task_digest FROM runs WHERE run_id = %s", (r.json()["run_id"],)).fetchone()
    assert row is not None and bytes(row["task_digest"]) == hot.digest()
    assert client.post("/api/runs", json={"live": {"task": "pricing", "pressure": "yes"}}).status_code == 400
