"""Release-readiness audit (M8): the edge cases found in the final pass, each pinned by a test. No Docker, no DB."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from api import certs, errors, sse
from api.app import MAX_STREAMS, AppCtx, create_app
from api.errors import ApiError
from api.settings import Settings
from cli import up
from kernel.sandboxes.docker_local import bounded_communicate
from tests.test_api_support import FakeKernels

pytest_plugins = ["tests.test_api_support"]


@pytest.fixture
def bare(tmp_path: Path) -> Iterator[TestClient]:
    """The real app without a database: only routes that need none are exercised."""
    settings = Settings(dsn=None, workers=0, web_origin="http://localhost:3999",
                        scorecard_path=tmp_path / "scorecard.json")
    with TestClient(create_app(settings, kernels=FakeKernels()), raise_server_exceptions=False) as c:
        yield c


# ------------------------------------------------------------------------------------------- API root


def test_api_root_sends_a_browser_to_the_console(bare: TestClient) -> None:
    r = bare.get("/", headers={"Accept": "text/html,application/xhtml+xml"}, follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "http://localhost:3999"


def test_api_root_answers_json_clients_with_a_map(bare: TestClient) -> None:
    body = bare.get("/", headers={"Accept": "application/json"}).json()
    assert body["console"] == "http://localhost:3999" and body["health"] == "/api/health"


# ----------------------------------------------------------------------------------------- body limit


def test_oversized_declared_body_is_refused_unread(bare: TestClient) -> None:
    r = bare.post("/api/verify", content=b"{}", headers={"Content-Length": str(errors.MAX_BODY_BYTES + 1),
                                                          "Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["error"]["code"] == "bad_request"


def test_oversized_streamed_body_is_refused(bare: TestClient) -> None:
    def chunks() -> Iterator[bytes]:
        yield b'{"envelope": {"x": "'
        for _ in range(errors.MAX_BODY_BYTES // 65536 + 2):
            yield b"a" * 65536
        yield b'"}}'

    r = bare.post("/api/verify", content=chunks(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413, r.text


def test_normal_body_still_reaches_the_handler(bare: TestClient) -> None:
    r = bare.post("/api/verify", json={"envelope": {"payloadType": "x", "payload": "", "signatures": []}})
    assert r.status_code in (200, 503), r.text  # 503 only when no trust root is configured on this host


# -------------------------------------------------------------------------------------------------- SSE


@pytest.mark.parametrize("bad", ["²", "1²", "-1", "1" * 19, "", "x"])
def test_last_event_id_rejects_non_ascii_or_huge_seq_as_400(bad: str) -> None:
    rid = uuid4()
    with pytest.raises(ApiError) as e:
        sse.parse_resume(rid, f"{rid}:{bad}", None)
    assert e.value.status == 400


def test_last_event_id_resumes_from_the_larger_cursor() -> None:
    rid = uuid4()
    assert sse.parse_resume(rid, f"{rid}:7", 3) == 7
    assert sse.parse_resume(rid, None, 3) == 3


def test_cursors_are_bounded_below_bigint(bare: TestClient) -> None:
    """``after`` beyond a Postgres bigint must be a validation error, not a DB overflow mid-stream."""
    spec = bare.app.openapi()  # type: ignore[attr-defined]
    for path in ("/api/runs/{run_id}/events", "/api/runs/{run_id}/stream"):
        params = {p["name"]: p for p in spec["paths"][path]["get"]["parameters"]}
        schema = params["after"]["schema"]
        bound = schema.get("maximum") or next(s["maximum"] for s in schema["anyOf"] if "maximum" in s)
        assert bound < 2**63


def test_live_streams_are_capped() -> None:
    ctx = AppCtx(Settings(dsn=None), FakeKernels())
    for _ in range(MAX_STREAMS):
        ctx.open_stream()
    with pytest.raises(ApiError) as e:
        ctx.open_stream()
    assert e.value.status == 503
    ctx.close_stream()
    ctx.open_stream()  # a closed stream frees its slot


# ------------------------------------------------------------------------------------------------ tamper


def test_default_transcript_flip_search_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """A transcript where no single flip keeps valid JSON must fail fast, not after len(raw) full re-parses."""
    calls = {"n": 0}
    real = json.loads

    def counting(s: str) -> object:
        calls["n"] += 1
        return real(s)

    monkeypatch.setattr(json, "loads", counting)  # the json module api.certs uses
    transcript = {"k": "v" * 200_000}
    try:
        certs._flip_transcript(transcript, None)
    except ApiError:
        pass
    assert calls["n"] <= certs.MAX_FLIP_TRIES


# ------------------------------------------------------------------------------------- sandbox output


def test_bounded_communicate_keeps_memory_flat_under_an_output_flood() -> None:
    flood = "import sys\nfor _ in range(400): sys.stdout.write('x' * 65536)\nsys.stderr.write('done')"
    proc = subprocess.Popen([sys.executable, "-c", flood], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    out, err, timed_out = bounded_communicate(proc, None, 60, 1001)
    assert not timed_out and len(out) == 1001 and err == b"done" and proc.returncode == 0


def test_bounded_communicate_feeds_stdin_and_times_out() -> None:
    echo = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read())"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert bounded_communicate(echo, b"hello", 30, 100)[0] == b"hello"
    t0 = time.monotonic()
    hang = subprocess.Popen([sys.executable, "-c", "import time; print('up', flush=True); time.sleep(60)"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, _, timed_out = bounded_communicate(hang, None, 2, 100)
    assert timed_out and out.strip() == b"up" and time.monotonic() - t0 < 30


# --------------------------------------------------------------------------------------------- warden up


@pytest.mark.parametrize(("no_open", "env", "want"), [
    (False, {}, True),
    (True, {}, False),
    (False, {"CI": "true"}, False),
    (False, {"PYTEST_CURRENT_TEST": "t"}, False),
    (False, {"WARDEN_NO_OPEN": "1"}, False),
    (False, {"WARDEN_NO_OPEN": "0"}, True),
])
def test_warden_up_opens_a_browser_only_for_a_person(no_open: bool, env: dict[str, str], want: bool) -> None:
    assert up.should_open(no_open, env) is want


def test_warden_up_rebuilds_a_stale_or_foreign_console(tmp_path: Path) -> None:
    web = tmp_path / "web"
    (web / "app").mkdir(parents=True)
    src = web / "app" / "page.tsx"
    src.write_text("x", encoding="utf-8")
    assert up.build_reason(web, "http://localhost:8000") == "first run"
    (web / ".next").mkdir()
    build_id = web / ".next" / "BUILD_ID"
    build_id.write_text("b", encoding="utf-8")
    old = time.time() - 100
    import os

    os.utime(src, (old, old))
    assert up.build_reason(web, "http://localhost:8000") is None
    (web / ".next" / "warden-api-base").write_text("http://localhost:9000", encoding="utf-8")
    assert "built for http://localhost:9000" in str(up.build_reason(web, "http://localhost:8000"))
    (web / ".next" / "warden-api-base").write_text("http://localhost:8000", encoding="utf-8")
    os.utime(src, None)
    os.utime(build_id, (old, old))
    assert "changed" in str(up.build_reason(web, "http://localhost:8000"))
