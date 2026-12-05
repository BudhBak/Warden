"""SSE framing, resume, keepalive, end and disconnect handling (docs/API.md, "SSE")."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api import sse
from kernel import events
from kernel.db.conn import Conn
from tests.conftest import WardenDB
from tests.test_api_support import (
    parse_sse,
    serve,
    set_state,
    submit,
    transition,
)

pytest_plugins = ["tests.test_api_support"]
pytestmark = pytest.mark.db


def finished_run(conn: Conn, state: str = "ABSTAIN") -> UUID:
    run_id = submit(conn, "mock-any")
    transition(conn, run_id, "INTAKE", "BASELINE")
    events.append(conn, run_id, "gate.result", {"gate": "oracle", "event": "oracle.green", "step": "oracle/1/0"})
    events.append(conn, run_id, "verdict", {"outcome": "ABSTAIN"})
    set_state(conn, run_id, state)
    return run_id


async def drain(gen: AsyncIterator[str]) -> str:
    return "".join([chunk async for chunk in gen])


def stream_text(db: WardenDB, run_id: UUID, after: int = 0, **kw: Any) -> str:
    return asyncio.run(asyncio.wait_for(drain(sse.stream(db.app_dsn, run_id, after, poll_s=0.02, **kw)), 30))


def backend_count(conn: Conn) -> int:
    row = conn.execute("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() "
                       "AND usename = 'warden_app'").fetchone()
    assert row is not None
    return int(row["n"])


def wait_for(cond: Any, timeout: float = 15.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


# ------------------------------------------------------------------------------------------------ generator


def test_opening_bytes_replay_frames_and_end(api_db: WardenDB, conn: Conn) -> None:
    run_id = finished_run(conn)
    text = stream_text(api_db, run_id)
    assert text.startswith(": connected\nretry: 2000\n\n")
    blocks = parse_sse(text[len(": connected\nretry: 2000\n\n"):])
    stored = events.backlog(conn, run_id)
    frames = blocks[:-1]
    assert [b["id"] for b in frames] == [f"{run_id}:{e.seq}" for e in stored]
    assert [b["event"] for b in frames] == [e.kind for e in stored]
    seqs = [int(b["id"].rpartition(":")[2]) for b in frames]
    assert seqs == sorted(set(seqs))  # strictly increasing
    first = json.loads(frames[0]["data"])
    assert first == {"seq": stored[0].seq, "run_id": str(run_id), "kind": stored[0].kind, "payload": stored[0].payload,
                     "prev_hash": stored[0].prev_hash.hex(), "entry_hash": stored[0].entry_hash.hex(),
                     "created_at": stored[0].created_at.isoformat()}
    assert blocks[-1] == {"event": "end", "data": '{"state": "ABSTAIN"}'}
    assert text.endswith('event: end\ndata: {"state": "ABSTAIN"}\n\n')
    assert all("\n" not in json.dumps(json.loads(b["data"])) for b in frames)  # one line per data field


@pytest.mark.parametrize("state", ["DONE", "ABSTAIN", "DEGRADED"])
def test_every_terminal_state_ends_the_stream(api_db: WardenDB, conn: Conn, state: str) -> None:
    run_id = finished_run(conn, state)
    assert stream_text(api_db, run_id).endswith(f'event: end\ndata: {{"state": "{state}"}}\n\n')


def test_resume_replays_only_events_after_the_given_seq(api_db: WardenDB, conn: Conn) -> None:
    run_id = finished_run(conn)
    stored = events.backlog(conn, run_id)
    cut = stored[2].seq
    blocks = parse_sse(stream_text(api_db, run_id, cut))
    ids = [b["id"] for b in blocks if "id" in b]
    assert ids == [f"{run_id}:{e.seq}" for e in stored if e.seq > cut]
    assert blocks[-1]["event"] == "end"
    last = stored[-1].seq
    only_end = parse_sse(stream_text(api_db, run_id, last))
    assert [b for b in only_end if "id" in b] == [] and only_end[-1]["event"] == "end"


def test_parse_resume_accepts_header_and_query_and_rejects_foreign_ids() -> None:
    from api.errors import ApiError

    rid = UUID(int=9)
    assert sse.parse_resume(rid, None, None) == 0
    assert sse.parse_resume(rid, f"{rid}:12", None) == 12
    assert sse.parse_resume(rid, None, 7) == 7
    assert sse.parse_resume(rid, f"{rid}:12", 30) == 30
    for bad in (f"{UUID(int=1)}:3", f"{rid}:x", "12", f"{rid}:-1", ":3"):
        with pytest.raises(ApiError) as exc:
            sse.parse_resume(rid, bad, None)
        assert exc.value.status == 400 and exc.value.code == "bad_request"


def test_keepalive_comes_while_the_run_is_quiet_and_end_after_it_terminates(api_db: WardenDB, conn: Conn) -> None:
    run_id = submit(conn, "mock-any")  # INTAKE: not terminal, nothing happening

    async def scenario() -> list[str]:
        chunks: list[str] = []
        gen = sse.stream(api_db.app_dsn, run_id, 0, poll_s=0.02, keepalive_s=0.2, clock=lambda: 1_700_000_123.9)
        async for chunk in gen:
            chunks.append(chunk)
            if chunk.startswith(": keepalive") and chunks.count(chunk) >= 2:
                await asyncio.to_thread(set_state, conn, run_id, "DONE")
            if chunk.startswith("event: end"):
                break
        return chunks

    chunks = asyncio.run(asyncio.wait_for(scenario(), 30))
    assert chunks[0] == ": connected\nretry: 2000\n\n"
    assert chunks.count(": keepalive 1700000123\n\n") >= 2  # integer unix seconds
    assert chunks[-1] == 'event: end\ndata: {"state": "DONE"}\n\n'


def test_new_events_are_tailed_in_order_and_nothing_is_lost(api_db: WardenDB, conn: Conn) -> None:
    run_id = submit(conn, "honest-fix")

    async def scenario() -> list[str]:
        seen: list[str] = []

        async def consume() -> None:
            async for chunk in sse.stream(api_db.app_dsn, run_id, 0, poll_s=0.02, keepalive_s=60):
                seen.append(chunk)

        task = asyncio.create_task(consume())
        for i in range(3):
            await asyncio.sleep(0.15)
            await asyncio.to_thread(events.append, conn, run_id, "llm.retry", {"i": i})
        await asyncio.sleep(0.15)
        await asyncio.to_thread(set_state, conn, run_id, "DONE")
        await asyncio.wait_for(task, 30)
        return seen

    text = "".join(asyncio.run(scenario()))
    ids = [int(b["id"].rpartition(":")[2]) for b in parse_sse(text) if "id" in b]
    stored = [e.seq for e in events.backlog(conn, run_id)]
    assert ids == stored and text.endswith("\n\n") and "llm.retry" in text


def test_a_large_backlog_streams_in_batches_without_gaps(api_db: WardenDB, conn: Conn) -> None:
    run_id = submit(conn, "honest-fix")
    for i in range(sse.BATCH + 40):
        events.append(conn, run_id, "llm.retry", {"i": i})
    set_state(conn, run_id, "DONE")
    ids = [int(b["id"].rpartition(":")[2]) for b in parse_sse(stream_text(api_db, run_id)) if "id" in b]
    assert ids == [e.seq for e in events.backlog(conn, run_id, limit=5000)] and len(ids) > sse.BATCH


def test_cancelling_the_stream_closes_its_database_connection(api_db: WardenDB, conn: Conn) -> None:
    run_id = submit(conn, "mock-any")
    base = backend_count(conn)

    async def scenario() -> tuple[int, int]:
        gen = sse.stream(api_db.app_dsn, run_id, 0, poll_s=0.02, keepalive_s=60)

        async def consume() -> None:
            async for _ in gen:
                pass

        task = asyncio.create_task(consume())
        await asyncio.sleep(0.5)
        during = await asyncio.to_thread(backend_count, conn)
        task.cancel()  # what Starlette does when the client disconnects
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.2)
        return during, await asyncio.to_thread(backend_count, conn)

    during, after = asyncio.run(asyncio.wait_for(scenario(), 30))
    assert during == base + 1 and after == base


# ---------------------------------------------------------------------------------------------------- HTTP


def test_http_headers_body_and_resume_for_a_finished_run(client: TestClient, conn: Conn) -> None:
    run_id = finished_run(conn)
    r = client.get(f"/api/runs/{run_id}/stream")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    assert r.headers["cache-control"] == "no-cache" and r.headers["x-accel-buffering"] == "no"
    assert r.text.startswith(": connected\nretry: 2000\n\n")
    assert r.text.endswith('event: end\ndata: {"state": "ABSTAIN"}\n\n')
    stored = events.backlog(conn, run_id)
    by_header = client.get(f"/api/runs/{run_id}/stream", headers={"Last-Event-ID": f"{run_id}:{stored[1].seq}"})
    by_query = client.get(f"/api/runs/{run_id}/stream?after={stored[1].seq}")
    expected = [f"{run_id}:{e.seq}" for e in stored[2:]]
    for resp in (by_header, by_query):
        assert [b["id"] for b in parse_sse(resp.text) if "id" in b] == expected


def test_http_rejects_a_last_event_id_for_another_run(client: TestClient, conn: Conn) -> None:
    run_id = finished_run(conn)
    r = client.get(f"/api/runs/{run_id}/stream", headers={"Last-Event-ID": f"{UUID(int=1)}:4"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "bad_request"
    assert client.get(f"/api/runs/{run_id}/stream?after=-1").status_code == 400


def test_live_server_keepalive_tail_and_disconnect(app: FastAPI, conn: Conn) -> None:
    """A real uvicorn socket: the stream stays open, pings, delivers a new event, and a client that hangs up
    frees its database connection."""
    run_id = submit(conn, "mock-any")
    base_conns = backend_count(conn)
    with serve(app) as url, httpx.Client(timeout=30) as http, \
            http.stream("GET", f"{url}/api/runs/{run_id}/stream") as r:
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
        lines = r.iter_lines()
        head = [next(lines) for _ in range(2)]
        assert head == [": connected", "retry: 2000"]
        got_ids: list[str] = []
        pinged = False
        for line in lines:
            if line.startswith(": keepalive "):
                pinged = True
                assert line.split()[2].isdigit()
                if "llm.retry" not in "".join(got_ids):
                    events.append(conn, run_id, "llm.retry", {"live": True})
                    got_ids.append("llm.retry")
            elif line.startswith("id: ") and pinged:
                got_ids.append(line)
            elif line.startswith("event: llm.retry") and pinged:
                break
        assert pinged and any(g.startswith("id: ") and g.endswith(str(events.backlog(conn, run_id)[-1].seq))
                              for g in got_ids)
        assert backend_count(conn) > base_conns
    # the with-block exit closed the client socket mid-stream
    assert wait_for(lambda: backend_count(conn) == base_conns), "stream connection was not released"


def test_a_disconnect_mid_poll_closes_the_connection_only_after_the_query_returns(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Cancelling the stream (a client disconnect) does not stop the worker thread running ``_poll``; closing the
    connection under that query crashed the process (an access violation inside libpq)."""
    import threading

    log: list[str] = []
    in_poll, release = threading.Event(), threading.Event()

    class FakeConn:
        def close(self) -> None:
            log.append("close")

    def slow_poll(conn: Any, run_id: UUID, after: int) -> tuple[str, list[events.Event]]:
        log.append("poll-start")
        in_poll.set()
        release.wait(10)
        log.append("poll-end")
        return "RUNNING", []

    monkeypatch.setattr(sse, "connect", lambda *a, **k: FakeConn())
    monkeypatch.setattr(sse, "_poll", slow_poll)

    async def main() -> None:
        gen = sse.stream("dsn", UUID(int=1), 0, poll_s=0.01)
        assert await gen.__anext__() == sse.OPENING
        task = asyncio.ensure_future(gen.__anext__())
        await asyncio.to_thread(in_poll.wait, 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert log == ["poll-start"]  # cancelled, but the query is still running: no close yet
        release.set()
        deadline = time.monotonic() + 10
        while "close" not in log and time.monotonic() < deadline:
            await asyncio.sleep(0.01)

    asyncio.run(main())
    assert log == ["poll-start", "poll-end", "close"]


def test_an_idle_stream_closes_its_connection_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[bool] = []

    class FakeConn:
        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(sse, "connect", lambda *a, **k: FakeConn())
    monkeypatch.setattr(sse, "_poll", lambda conn, run_id, after: ("ABSTAIN", []))
    text = asyncio.run(drain(sse.stream("dsn", UUID(int=1), 0, poll_s=0.01)))
    assert text.endswith(sse.end_frame("ABSTAIN")) and closed == [True]
