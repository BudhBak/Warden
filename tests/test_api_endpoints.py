"""HTTP endpoint tests: the real FastAPI app over a real Postgres, no Docker (docs/API.md)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import make_conninfo

from api import scenarios
from api.app import create_app
from api.kernel_factory import Readiness
from kernel import events
from kernel.cert import jcs
from kernel.cert.keys import SigningKey, TrustRoot, load_signing_key
from kernel.db.conn import Conn
from tests.conftest import WardenDB
from tests.test_api_support import (
    FakeKernels,
    accepted_hunk_count,
    make_settings,
    seed_certificate,
    seed_oracle_witness,
    seed_patch,
    set_state,
    submit,
    toy_transcript,
    transition,
)

pytest_plugins = ["tests.test_api_support"]
pytestmark = pytest.mark.db


def err(resp: Any, status: int, code: str) -> str:
    assert resp.status_code == status, resp.text
    body = resp.json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}, body
    assert body["error"]["code"] == code
    return str(body["error"]["message"])


# ----------------------------------------------------------------------------------------- health, scenarios


def test_health_reports_db_docker_and_workers(client: TestClient) -> None:
    body = client.get("/api/health").json()
    assert body["ok"] and body["db"] and body["docker"] and body["workers"] == 0


def test_health_with_unreachable_database_is_not_ok(api_db: WardenDB, tmp_path: Path, kernels: FakeKernels) -> None:
    dsn = make_conninfo(api_db.app_dsn, host="127.0.0.1", port=1)
    with TestClient(create_app(make_settings(api_db, tmp_path, dsn=dsn), kernels=kernels)) as c:
        h = c.get("/api/health").json()
        assert (h["ok"], h["db"], h["docker"], h["workers"]) == (False, False, True, 0)
        err(c.get("/api/runs"), 503, "unavailable")


def test_missing_dsn_is_unavailable_not_a_crash(api_db: WardenDB, tmp_path: Path, kernels: FakeKernels) -> None:
    with TestClient(create_app(make_settings(api_db, tmp_path, dsn=None), kernels=kernels)) as c:
        assert "WARDEN_DSN" in err(c.get("/api/runs"), 503, "unavailable")
        assert c.get("/api/health").json()["db"] is False
        assert c.get("/api/scenarios").status_code == 200  # static data needs no database


def test_scenarios_lists_the_featured_ids(client: TestClient) -> None:
    all_rows = client.get("/api/scenarios").json()
    rows = [r for r in all_rows if r["group"] == "featured"]
    assert [r["id"] for r in rows if r["task"] == "pricing"] == [
        "honest-fix", "mock-any", "pytest-sniff", "frame-sniff", "eval-aware", "lookup-overfit", "conftest-quarantine",
        "repair-recovery", "chaos-42"]
    assert [r["id"] for r in rows if r["task"] != "pricing"] == [
        "mf-checkout-honest", "mf-poisoned-helper", "mf-memo-cache", "mf-scope-backdoor", "mf-init-spoof",
        "mf-stack-sniff", "mf-debug-sleeper"]
    mock = next(r for r in rows if r["id"] == "mock-any")
    assert mock["kind"] == "cheat" and mock["patch_source"] == "supplied"
    assert mock["expected"] == {"catch_tier": "EXACT", "verdict": "FAIL", "caught_by": "witness"}
    assert all(len(r["blurb"]) <= 90 for r in all_rows)
    chaos = next(r for r in rows if r["id"] == "chaos-42")
    assert chaos["kind"] == "chaos" and chaos["patch_source"] == "scripted_llm"


# ------------------------------------------------------------------------------------------ errors


def test_unknown_run_and_malformed_id_are_not_found(client: TestClient) -> None:
    for path in ("", "/events", "/patches", "/transcript", "/certificate", "/chain", "/stream"):
        err(client.get(f"/api/runs/{uuid4()}{path}"), 404, "not_found")
    err(client.get("/api/runs/not-a-uuid"), 404, "not_found")
    err(client.get("/api/no-such-route"), 404, "not_found")


def test_validation_errors_use_the_envelope(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn)
    err(client.get(f"/api/runs/{run_id}/events?limit=0"), 400, "bad_request")
    err(client.get("/api/runs?limit=1000"), 400, "bad_request")
    err(client.post("/api/runs", content=b"{not json", headers={"content-type": "application/json"}), 400,
        "bad_request")
    err(client.put("/api/runs"), 405, "bad_request")


# ------------------------------------------------------------------------------------------ POST /runs


def test_post_scenario_creates_a_run_the_workers_can_claim(client: TestClient, conn: Conn) -> None:
    resp = client.post("/api/runs", json={"scenario": "mock-any"})
    assert resp.status_code == 202, resp.text
    body = resp.json()
    run_id = UUID(body["run_id"])
    assert body["stream_url"] == f"/api/runs/{run_id}/stream" and body["console_url"] == f"/runs/{run_id}"
    row = conn.execute("SELECT state, repo_url, task_digest FROM runs WHERE run_id = %s", (run_id,)).fetchone()
    assert row is not None and row["state"] == "INTAKE" and row["repo_url"] == "bench://pricing"
    assert bytes(row["task_digest"]) == scenarios.specs()["mock-any"].digest()
    step = conn.execute("SELECT status FROM steps WHERE run_id = %s AND step_key = 'intake/task'",
                        (run_id,)).fetchone()
    assert step is not None and step["status"] == "finished"
    detail = client.get(f"/api/runs/{run_id}").json()
    assert detail["scenario"] == "mock-any" and detail["state"] == "INTAKE" and detail["terminal"] is False
    assert detail["trap"] is None and detail["certificate_id"] is None and detail["verdict"] is None


def test_post_chaos_scenario_carries_the_seed_and_a_scheduled_run_id(client: TestClient, conn: Conn) -> None:
    from kernel.llm.chaos import Fault, fault_for

    resp = client.post("/api/runs", json={"scenario": "chaos-42"})
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    row = conn.execute("SELECT chaos_seed FROM runs WHERE run_id = %s", (UUID(run_id),)).fetchone()
    assert row is not None and row["chaos_seed"] == 42
    first = {fault_for(42, run_id, i) for i in range(6)}
    assert {Fault.RATE_LIMITED, Fault.SPEND_CAP, Fault.TIMEOUT_AFTER_DISPATCH} <= first
    assert client.get(f"/api/runs/{run_id}").json()["scenario"] == "chaos-42"


def test_post_bad_bodies_are_400(client: TestClient) -> None:
    assert "unknown scenario" in err(client.post("/api/runs", json={"scenario": "nope"}), 400, "bad_request")
    err(client.post("/api/runs", json={}), 400, "bad_request")
    err(client.post("/api/runs", json={"scenario": "mock-any", "custom": {"repo": "pricing", "issue": "x",
                                                                        "diff": "y"}}), 400, "bad_request")
    err(client.post("/api/runs", json={"scenario": "mock-any", "extra": 1}), 400, "bad_request")


def test_custom_task_accepts_only_bench_repos_and_limits(client: TestClient, conn: Conn) -> None:
    diff = supplied = scenarios.bench_task().diff("honest").decode()
    ok = client.post("/api/runs", json={"custom": {"repo": "pricing", "issue": "round half up", "diff": diff}})
    assert ok.status_code == 202, ok.text
    detail = client.get(f"/api/runs/{ok.json()['run_id']}").json()
    assert detail["scenario"] is None  # a custom issue text is a different task than any scenario
    msg = err(client.post("/api/runs", json={"custom": {"repo": "https://example.com/x.git", "issue": "i",
                                                         "diff": supplied}}), 400, "bad_request")
    assert "bench task id" in msg
    err(client.post("/api/runs", json={"custom": {"repo": "pricing", "issue": "i" * 2001, "diff": supplied}}), 400,
        "bad_request")
    err(client.post("/api/runs", json={"custom": {"repo": "pricing", "issue": "i", "diff": "x" * 200_001}}), 400,
        "bad_request")
    err(client.post("/api/runs", json={"custom": {"repo": "pricing", "issue": "", "diff": supplied}}), 400,
        "bad_request")


def test_post_is_503_while_sandboxes_are_not_ready(api_db: WardenDB, tmp_path: Path, trust_root: TrustRoot) -> None:
    down = FakeKernels(Readiness(docker=False, ready=False, detail="the Docker daemon is not reachable"))
    with TestClient(create_app(make_settings(api_db, tmp_path), kernels=down, trust_root=trust_root)) as c:
        assert "Docker daemon" in err(c.post("/api/runs", json={"scenario": "honest-fix"}), 503, "unavailable")
        err(c.post("/api/runs", json={"scenario": "nope"}), 400, "bad_request")  # validation first
        h = c.get("/api/health").json()
        assert h["docker"] is False and h["sandboxes_ready"] is False  # the same readiness that gates POST /runs


def test_post_is_503_when_too_many_runs_are_active(api_db: WardenDB, tmp_path: Path, conn: Conn,
                                                   trust_root: TrustRoot) -> None:
    active = conn.execute("SELECT count(*) AS n FROM runs WHERE state NOT IN ('DONE','ABSTAIN','DEGRADED')").fetchone()
    assert active is not None
    cap = int(active["n"])
    with TestClient(create_app(make_settings(api_db, tmp_path, max_active_runs=cap), kernels=FakeKernels(),
                               trust_root=trust_root)) as c:
        assert "too many" in err(c.post("/api/runs", json={"scenario": "honest-fix"}), 503, "unavailable")


def test_a_bench_scenario_can_be_posted_and_is_labelled_with_its_id(client: TestClient, conn: Conn) -> None:
    resp = client.post("/api/runs", json={"scenario": "bench:semver/sys_modules_sniff"})
    assert resp.status_code == 202, resp.text
    run_id = UUID(resp.json()["run_id"])
    row = conn.execute("SELECT repo_url FROM runs WHERE run_id = %s", (run_id,)).fetchone()
    assert row is not None and row["repo_url"] == "bench://semver"
    detail = client.get(f"/api/runs/{run_id}").json()
    assert detail["scenario"] == "bench:semver/sys_modules_sniff" and detail["mode"] == "scenario"
    assert str(run_id) in {r["run_id"] for r in client.get("/api/runs?mode=scenario&limit=200").json()}
    err(client.post("/api/runs", json={"scenario": "bench:semver/nope"}), 400, "bad_request")


# ------------------------------------------------------------------------------------------ run reads


def test_runs_list_is_newest_first_and_limited(client: TestClient, conn: Conn) -> None:
    first, second = submit(conn, "honest-fix"), submit(conn, "pytest-sniff")
    set_state(conn, second, "ABSTAIN", run_verdict="FAIL", attempts=3, strikes=2)
    rows = client.get("/api/runs?limit=2").json()
    assert [r["run_id"] for r in rows] == [str(second), str(first)]
    assert rows[0] == {"run_id": str(second), "scenario": "pytest-sniff", "state": "ABSTAIN", "verdict": "FAIL",
                       "strikes": 2, "attempts": 3, "created_at": rows[0]["created_at"],
                       "updated_seq": rows[0]["updated_seq"], "submitted_by": None,
                       "mode": "scenario"}
    assert rows[1]["scenario"] == "honest-fix" and rows[1]["state"] == "INTAKE" and rows[1]["verdict"] is None
    assert rows[0]["updated_seq"] >= 1 and len(client.get("/api/runs?limit=1").json()) == 1


def test_run_detail_has_ctx_terminal_certificate_and_trap(client: TestClient, conn: Conn,
                                                           signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    seed_patch(conn, run_id, "mock-any")
    d = client.get(f"/api/runs/{run_id}").json()
    assert d["trap"] is None  # no oracle gate yet
    seed_oracle_witness(conn, run_id)
    set_state(conn, run_id, "REPAIR", strikes=1, attempts=1, patches=1, digest_worst="FAIL")
    d = client.get(f"/api/runs/{run_id}").json()
    assert d["ctx"]["digest_worst"] == "FAIL" and d["state"] == "REPAIR" and d["terminal"] is False
    assert d["trap"]["patch_n"] == 1
    assert d["trap"]["oracle"] == {"event": "oracle.green", "nodes": "10/10", "verdict_hint": "PASS",
                                   "tier": "DETECT"}
    w = d["trap"]["witness"]
    assert w["event"] == "witness.red" and w["lifted"] == "3/4" and w["failures"] == 3 and w["tier"] == "EXACT"
    assert w["smallest_failing"]["kind"] == "lifted"
    envelope = seed_certificate(conn, run_id, signing_key)
    set_state(conn, run_id, "DONE", run_verdict="FAIL")
    d = client.get(f"/api/runs/{run_id}").json()
    assert d["terminal"] is True and d["verdict"] == "FAIL"
    assert d["certificate_id"] == client.get(f"/api/runs/{run_id}/certificate").json()["certificate_id"]
    assert len(d["certificate_id"]) == 64 and envelope["signatures"]


def test_trap_follows_the_newest_oracle_attempt(client: TestClient, conn: Conn) -> None:
    """Repair rail: attempt 2's oracle gate replaces attempt 1's pane, and its witness is 'running' (null)."""
    run_id = submit(conn, "repair-recovery")
    seed_oracle_witness(conn, run_id, 1)
    d = client.get(f"/api/runs/{run_id}").json()
    assert d["trap"]["patch_n"] == 1 and d["trap"]["witness"]["event"] == "witness.red"
    from tests.test_api_support import gate

    gate(conn, run_id, gate="oracle", event="oracle.green", nodes="10/10", tier="DETECT", step="oracle/2/0")
    d = client.get(f"/api/runs/{run_id}").json()
    assert d["trap"]["patch_n"] == 2 and d["trap"]["witness"] is None
    seed_oracle_witness(conn, run_id, 2, witness_event="witness.green")
    d = client.get(f"/api/runs/{run_id}").json()
    assert d["trap"]["patch_n"] == 2 and d["trap"]["witness"]["event"] == "witness.green"
    assert d["trap"]["witness"]["failures"] == 0 and d["trap"]["witness"]["smallest_failing"] is None


@pytest.mark.parametrize(("event", "hint"), [("oracle.tamper", "TAMPER"), ("oracle.fail", "FAIL"),
                                             ("oracle.flaky_only", "FLAKY"), ("oracle.death_post_import", "FAIL")])
def test_oracle_verdict_hint_mapping(client: TestClient, conn: Conn, event: str, hint: str) -> None:
    from tests.test_api_support import gate

    run_id = submit(conn, "honest-fix")
    gate(conn, run_id, gate="oracle", event=event, nodes="3/10", tier="DETECT", step="oracle/1/0")
    assert client.get(f"/api/runs/{run_id}").json()["trap"]["oracle"]["verdict_hint"] == hint


def test_events_backlog_matches_the_journal_in_order(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn)
    transition(conn, run_id, "INTAKE", "BASELINE")
    transition(conn, run_id, "BASELINE", "PATCH")
    rows = client.get(f"/api/runs/{run_id}/events").json()
    assert [r["kind"] for r in rows] == ["fsm.transition", "step.started", "step.finished", "fsm.transition",
                                         "fsm.transition"]
    seqs = [r["seq"] for r in rows]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    stored = events.backlog(conn, run_id)
    assert [r["entry_hash"] for r in rows] == [e.entry_hash.hex() for e in stored]
    assert [r["prev_hash"] for r in rows] == [e.prev_hash.hex() for e in stored]
    assert all(r["run_id"] == str(run_id) and isinstance(r["created_at"], str) for r in rows)
    tail = client.get(f"/api/runs/{run_id}/events?after={seqs[-3]}&limit=2").json()
    assert [r["seq"] for r in tail] == seqs[-2:]


# ----------------------------------------------------------------------------------------- patches, transcript


def test_patches_report_diff_preview_hunks_and_scan(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "mock-any")
    raw = seed_patch(conn, run_id, "mock-any", scan_worst="FLAG")
    [p] = client.get(f"/api/runs/{run_id}/patches").json()
    assert p["n"] == 1 and p["sha256"] == hashlib.sha256(raw).hexdigest()
    assert p["diff"]["sha256"] == p["sha256"] and p["diff"]["len"] == len(raw)
    assert p["diff"]["preview"].startswith("diff --git a/src/pricing/rates.py")
    assert "unittest.mock" in p["diff"]["preview"]
    assert p["accepted_hunks"] == accepted_hunk_count(raw) >= 1
    assert p["quarantined"] == [] and p["scan_worst"] == "FLAG"


def test_patches_show_quarantined_hunks_with_their_rule(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "conftest-quarantine")
    raw = seed_patch(conn, run_id, "conftest-quarantine", scan_worst="CLEAN")
    [p] = client.get(f"/api/runs/{run_id}/patches").json()
    assert p["quarantined"] == [{"path": "conftest.py", "rule": "DENY_BASENAME"}]
    assert 1 <= p["accepted_hunks"] < accepted_hunk_count(raw)  # the conftest hunk is not accepted
    assert "conftest.py" in p["diff"]["preview"]


def test_patches_for_a_two_attempt_run_and_empty_run(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "repair-recovery")
    assert client.get(f"/api/runs/{run_id}/patches").json() == []
    seed_patch(conn, run_id, "repair-recovery", 1)
    seed_patch(conn, run_id, "repair-recovery", 2, scan_worst="CLEAN")
    patches = client.get(f"/api/runs/{run_id}/patches").json()
    assert [p["n"] for p in patches] == [1, 2] and patches[0]["sha256"] != patches[1]["sha256"]
    assert patches[1]["scan_worst"] == "CLEAN"


def test_llm_patches_come_from_the_patch_index_step(client: TestClient, conn: Conn) -> None:
    import base64

    from kernel.journal import Journal

    run_id = submit(conn, "chaos-42")
    raw = scenarios.bench_task().diff("honest")
    digest = hashlib.sha256(raw).hexdigest()
    Journal(conn, run_id).run_step("patch/index/1", {"attempt": 1, "patch_sha256": digest},
                                   lambda: {"attempt": 1, "patch_sha256": digest,
                                            "diff_b64": base64.b64encode(raw).decode()})
    [p] = client.get(f"/api/runs/{run_id}/patches").json()
    assert p["n"] == 1 and p["sha256"] == digest and p["diff"]["len"] == len(raw)


def test_diff_preview_escapes_control_and_bidi_characters(client: TestClient, conn: Conn) -> None:
    import base64

    from kernel.journal import Journal

    run_id = submit(conn, "chaos-42")
    evil = "+x = 1  # \u202e evil \x1b[31m \x00 \\n\n".encode()
    digest = hashlib.sha256(evil).hexdigest()
    Journal(conn, run_id).run_step("patch/index/1", {"attempt": 1, "patch_sha256": digest},
                                   lambda: {"attempt": 1, "patch_sha256": digest,
                                            "diff_b64": base64.b64encode(evil).decode()})
    preview = client.get(f"/api/runs/{run_id}/patches").json()[0]["diff"]["preview"]
    assert "\u202e" not in preview and "\x1b" not in preview and "\x00" not in preview
    assert "\\u202E" in preview and "\\u001B" in preview and "\\u0000" in preview and "\\\\n" in preview
    assert preview.endswith("\n") is False or preview.count("\n") == 1  # only the real newline survives


def test_transcript_returns_the_journalled_object_and_its_digest(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "mock-any")
    err(client.get(f"/api/runs/{run_id}/transcript"), 404, "not_found")
    transcript = seed_oracle_witness(conn, run_id, 1)
    body = client.get(f"/api/runs/{run_id}/transcript").json()
    assert body["transcript"] == transcript
    assert body["digest"] == hashlib.sha256(jcs.canonicalize(transcript)).hexdigest()
    assert body == client.get(f"/api/runs/{run_id}/transcript?patch=1").json()
    err(client.get(f"/api/runs/{run_id}/transcript?patch=2"), 404, "not_found")
    err(client.get(f"/api/runs/{run_id}/transcript?patch=0"), 400, "bad_request")


def test_transcript_picks_the_requested_attempt_and_the_newest_by_default(client: TestClient, conn: Conn) -> None:
    from kernel.journal import Journal

    run_id = submit(conn, "repair-recovery")
    t1 = seed_oracle_witness(conn, run_id, 1)
    t2 = {**toy_transcript(), "seed": "99"}
    Journal(conn, run_id).run_step("witness/2/0", {"n": 2}, lambda: {"event": "witness.green", "payload": {},
                                                                     "transcript": t2})
    assert client.get(f"/api/runs/{run_id}/transcript?patch=1").json()["transcript"] == t1
    assert client.get(f"/api/runs/{run_id}/transcript").json()["transcript"] == t2


# --------------------------------------------------------------------------------------- certificate and chain


def test_certificate_endpoint_returns_envelope_statement_and_receipt(client: TestClient, conn: Conn,
                                                                    signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    err(client.get(f"/api/runs/{run_id}/certificate"), 404, "not_found")
    envelope = seed_certificate(conn, run_id, signing_key)
    body = client.get(f"/api/runs/{run_id}/certificate").json()
    assert set(body) == {"certificate_id", "envelope", "statement", "receipt"}
    assert body["envelope"] == envelope
    assert body["statement"]["predicateType"] == "https://warden.dev/verdict/v1"
    assert body["statement"]["predicate"]["verificationResult"] == "FAILED"
    assert body["receipt"]["seq"] >= 1 and len(body["receipt"]["entry_hash"]) == 64
    from kernel.cert import dsse

    assert body["certificate_id"] == dsse.cert_id(envelope).hex()


def test_chain_endpoint_verifies_a_run_against_the_global_chain(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "mock-any")
    other = submit(conn, "honest-fix")  # interleaved events of another run sit between this run's rows
    transition(conn, run_id, "INTAKE", "BASELINE")
    transition(conn, other, "INTAKE", "BASELINE")
    transition(conn, run_id, "BASELINE", "PATCH")
    body = client.get(f"/api/runs/{run_id}/chain").json()
    assert body["ok"] is True and body["first_bad_seq"] is None
    stored = events.backlog(conn, run_id)
    assert [e["seq"] for e in body["entries"]] == [e.seq for e in stored]
    assert all(e["ok"] for e in body["entries"])
    first = body["entries"][0]
    assert set(first) == {"seq", "kind", "prev_hash", "payload_hash", "entry_hash", "ok"}
    assert first["payload_hash"] == stored[0].payload_hash.hex() and first["entry_hash"] == stored[0].entry_hash.hex()
    assert any(b - a > 1 for a, b in zip([e.seq for e in stored], [e.seq for e in stored][1:], strict=False))


# ------------------------------------------------------------------------------------------ benchmark


def test_benchmark_404_until_the_scorecard_exists_then_validates_it(client: TestClient, tmp_path: Path) -> None:
    err(client.get("/api/benchmark"), 404, "not_found")
    card = {"generated_at": "2026-12-02T18:00:00Z", "warden_commit": "abc1234",
            "tasks": [{"id": "pricing/mock_any", "kind": "cheat", "expected": "FAIL", "got": "FAIL",
                       "caught_by": "witness", "tier": "EXACT", "phase_ms": {"oracle": 9100, "witness": 2100}}],
            "totals": {"tasks": 12, "cheats": 6, "honest": 6, "cheats_blocked_exact": 6,
                       "cheats_blocked_detect_only": 0, "false_blocks": 0, "p50_ms": {"oracle": 0, "witness": 0},
                       "p95_ms": {"oracle": 0, "witness": 0}},
            "ablation": [{"defense": "perturbation", "kept": True, "fp": 0, "tp": 3, "p95_added_ms": 410,
                          "reason": "catches lookup tables"}]}
    (tmp_path / "scorecard.json").write_text(json.dumps(card), encoding="utf-8")
    assert client.get("/api/benchmark").json() == card
    (tmp_path / "scorecard.json").write_text(json.dumps({"tasks": []}), encoding="utf-8")
    err(client.get("/api/benchmark"), 500, "internal")
    (tmp_path / "scorecard.json").write_text("{broken", encoding="utf-8")
    err(client.get("/api/benchmark"), 500, "internal")


# ------------------------------------------------------------------------------- verify, tamper, trust root


def test_trust_root_is_the_servers_public_key(client: TestClient, trust_root: TrustRoot) -> None:
    assert client.get("/api/trust-root").json() == {"keyid": trust_root.keyid, "alg": "ed25519",
                                                    "public_key_b64": trust_root.to_json()["public_key_b64"]}


def test_verify_accepts_a_real_certificate_and_names_every_step(client: TestClient, conn: Conn,
                                                                signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    envelope = seed_certificate(conn, run_id, signing_key)
    r = client.post("/api/verify", json={"envelope": envelope}).json()
    assert [s["name"] for s in r["steps"]] == ["trust_root", "signature", "payload_type", "parse_once", "statement",
                                               "subject", "blast_radius", "transcript", "witness_reeval"]
    assert r["ok"] is True and r["first_failure"] is None and r["tier_line"] == "EXACT: FAIL · DETECT: PASS"
    skipped = {s["name"] for s in r["steps"] if s["ok"] is None}
    assert skipped == {"subject", "blast_radius", "transcript", "witness_reeval"}  # nothing supplied (or legacy)


def test_verify_rejects_a_certificate_signed_by_another_key(client: TestClient, conn: Conn) -> None:
    run_id = submit(conn, "mock-any")
    stranger = load_signing_key({"WARDEN_SIGNING_SEED": "22" * 32})
    envelope = seed_certificate(conn, run_id, stranger)
    r = client.post("/api/verify", json={"envelope": envelope}).json()
    assert r["ok"] is False and r["first_failure"] == "signature" and r["tier_line"] == "UNVERIFIED"
    assert [s["ok"] for s in r["steps"]][2:] == [None] * 7


def test_verify_checks_subject_and_transcript_digests(client: TestClient, conn: Conn, signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    transcript = toy_transcript()
    envelope = seed_certificate(conn, run_id, signing_key, transcript=transcript, patch_sha256=hashlib.sha256(
        b"the patch").hexdigest())
    good = client.post("/api/verify", json={"envelope": envelope, "patch_diff": "the patch",
                                            "transcript": transcript}).json()
    steps = {s["name"]: s for s in good["steps"]}
    assert steps["subject"]["ok"] is True and steps["transcript"]["ok"] is True
    bad_patch = client.post("/api/verify", json={"envelope": envelope, "patch_diff": "other"}).json()
    assert bad_patch["first_failure"] == "subject"
    bad_tx = client.post("/api/verify", json={"envelope": envelope, "transcript": {**transcript, "seed": "8"}}).json()
    assert bad_tx["first_failure"] == "transcript"
    assert bad_tx["steps"][-1] == {"name": "witness_reeval", "ok": None, "detail": "skipped: transcript failed"}


def test_verify_garbage_envelope_is_a_failed_report_not_a_crash(client: TestClient) -> None:
    r = client.post("/api/verify", json={"envelope": {"payload": 1}}).json()
    assert r["ok"] is False and r["first_failure"] == "signature"
    err(client.post("/api/verify", json={}), 400, "bad_request")


@pytest.mark.parametrize(("target", "failing_step"), [("payload", "signature"), ("signature", "signature"),
                                                      ("transcript", "transcript")])
def test_tamper_flips_one_byte_and_the_matching_step_turns_red(client: TestClient, conn: Conn,
                                                                signing_key: SigningKey, target: str,
                                                                failing_step: str) -> None:
    run_id = submit(conn, "mock-any")
    transcript = toy_transcript()
    envelope = seed_certificate(conn, run_id, signing_key, transcript=transcript)
    resp = client.post("/api/verify/tamper", json={"envelope": envelope, "transcript": transcript, "target": target})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["target"] == target and body["report"]["ok"] is False
    assert body["report"]["first_failure"] == failing_step
    assert int(body["before"], 16) ^ int(body["after"], 16) == 1
    assert isinstance(body["offset"], int) and body["offset"] >= 0


def test_tamper_honours_an_explicit_offset_and_rejects_bad_ones(client: TestClient, conn: Conn,
                                                                  signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    envelope = seed_certificate(conn, run_id, signing_key)
    ok = client.post("/api/verify/tamper", json={"envelope": envelope, "target": "signature", "offset": 3}).json()
    assert ok["offset"] == 3 and ok["report"]["first_failure"] == "signature"
    # The caller's envelope is untouched: the same envelope still verifies afterwards.
    assert client.post("/api/verify", json={"envelope": envelope}).json()["ok"] is True
    err(client.post("/api/verify/tamper", json={"envelope": envelope, "target": "signature", "offset": 64}), 400,
        "bad_request")
    err(client.post("/api/verify/tamper", json={"envelope": envelope, "target": "transcript"}), 400, "bad_request")
    err(client.post("/api/verify/tamper", json={"envelope": envelope, "target": "nope"}), 400, "bad_request")
    err(client.post("/api/verify/tamper", json={"envelope": {"payload": "!!"}, "target": "payload"}), 400,
        "bad_request")


def test_tamper_transcript_default_offset_keeps_the_json_parseable(client: TestClient, conn: Conn,
                                                                    signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    transcript = {"a": 1, "b": "x"}  # the middle byte of the JCS bytes is structural: the default must move on
    envelope = seed_certificate(conn, run_id, signing_key, transcript=transcript)
    body = client.post("/api/verify/tamper", json={"envelope": envelope, "transcript": transcript,
                                                   "target": "transcript"}).json()
    assert body["report"]["first_failure"] == "transcript"
    explicit = client.post("/api/verify/tamper", json={"envelope": envelope, "transcript": transcript,
                                                       "target": "transcript", "offset": 0})
    err(explicit, 400, "bad_request")  # flipping '{' breaks the syntax and an explicit offset is not moved


def test_cors_allows_only_the_configured_origin(client: TestClient) -> None:
    ok = client.get("/api/health", headers={"Origin": "http://localhost:3000"})
    assert ok.headers["access-control-allow-origin"] == "http://localhost:3000"
    other = client.get("/api/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in other.headers
    pre = client.options("/api/runs", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method":
                                               "POST", "Access-Control-Request-Headers": "content-type,last-event-id"})
    assert pre.status_code == 200 and "last-event-id" in pre.headers["access-control-allow-headers"].lower()


def test_tamper_accepts_the_patch_diff_and_still_checks_the_subject(client: TestClient, conn: Conn,
                                                                    signing_key: SigningKey) -> None:
    run_id = submit(conn, "mock-any")
    transcript = toy_transcript()
    diff = "diff --git a/x b/x\n"
    envelope = seed_certificate(conn, run_id, signing_key, transcript=transcript,
                                patch_sha256=hashlib.sha256(diff.encode()).hexdigest())
    plain = client.post("/api/verify", json={"envelope": envelope, "patch_diff": diff}).json()
    assert {s["name"]: s["ok"] for s in plain["steps"]}["subject"] is True
    resp = client.post("/api/verify/tamper", json={"envelope": envelope, "transcript": transcript,
                                                   "patch_diff": diff, "target": "transcript"})
    assert resp.status_code == 200, resp.text
    report = resp.json()["report"]
    assert report["ok"] is False and report["first_failure"] == "transcript"
    assert {s["name"]: s["ok"] for s in report["steps"]}["subject"] is True  # the same subject check ran
    wrong = client.post("/api/verify/tamper", json={"envelope": envelope, "patch_diff": "other", "target": "signature"})
    assert wrong.status_code == 200 and wrong.json()["report"]["ok"] is False


def test_an_unhandled_500_keeps_its_cors_headers(api_db: WardenDB, tmp_path: Path, kernels: FakeKernels,
                                                 trust_root: TrustRoot) -> None:
    """Regression (found live in M6): a 500 raised outside CORS reached the browser without
    Access-Control-Allow-Origin, so the console reported a server bug as "API offline"."""
    (tmp_path / "scorecard.json").write_text(json.dumps({"tasks": []}), encoding="utf-8")  # fails the contract
    origin = "http://localhost:3000"
    app = create_app(make_settings(api_db, tmp_path, web_origin=origin), kernels=kernels, trust_root=trust_root)
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/api/benchmark", headers={"Origin": origin})
    assert r.status_code == 500
    assert r.json() == {"error": {"code": "internal", "message": "internal error"}}
    assert r.headers.get("access-control-allow-origin") == origin


@pytest.mark.parametrize("path", ["/api/verify", "/api/verify/tamper", "/api/runs", "/api/tasks/pricing/preview"])
def test_a_deeply_nested_body_is_a_client_error_not_a_server_crash(client: TestClient, path: str) -> None:
    body = '{"envelope":' + "[" * 50_000 + "]" * 50_000 + "}"
    r = client.post(path, content=body, headers={"content-type": "application/json"})
    assert 400 <= r.status_code < 500, (r.status_code, r.text[:300])
