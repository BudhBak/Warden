"""Server-sent events for one run (docs/API.md, "SSE").

The stream is a replay of the Postgres journal followed by a 250 ms poll tail, so it needs no NOTIFY and every
reconnect (``Last-Event-ID: <run_id>:<seq>`` or ``?after=<seq>``) resumes losslessly. The generator owns its own
database connection, runs every query in a worker thread (the event loop never blocks on Postgres) and releases the
connection in ``finally``, which Starlette triggers by cancelling the response task when the client disconnects (the
close waits for a query still running in its worker thread: see ``_release``).
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from collections.abc import AsyncIterator, Callable
from typing import Final
from uuid import UUID

from api.errors import bad_request
from api.store import TERMINAL, event_out
from kernel import events
from kernel.db.conn import Conn, connect

log = logging.getLogger(__name__)

HEADERS: Final = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
RETRY_MS: Final = 2000
OPENING: Final = f": connected\nretry: {RETRY_MS}\n\n"
BATCH: Final = 500


def parse_resume(run_id: UUID, last_event_id: str | None, after: int | None) -> int:
    """The highest seq the client already has: ``Last-Event-ID`` (``<run_id>:<seq>``) and ``?after=``, whichever
    is larger. A Last-Event-ID that names another run, or is malformed, is a client error rather than a replay."""
    seq = after or 0
    if last_event_id:
        rid, sep, num = last_event_id.rpartition(":")
        # ASCII digits only: str.isdigit() also accepts e.g. "²", which int() then rejects (a 500, not a 400)
        if not sep or not (num.isascii() and num.isdigit()) or len(num) > 18 or rid != str(run_id):
            raise bad_request("Last-Event-ID must be '<run_id>:<seq>' for this run")
        seq = max(seq, int(num))
    return seq


def frame(ev: events.Event) -> str:
    return f"id: {ev.run_id}:{ev.seq}\nevent: {ev.kind}\ndata: {event_out(ev).model_dump_json()}\n\n"


def end_frame(state: str) -> str:
    return f"event: end\ndata: {json.dumps({'state': state})}\n\n"


def keepalive_frame(unix: float) -> str:
    return f": keepalive {int(unix)}\n\n"


def _poll(conn: Conn, run_id: UUID, after: int) -> tuple[str, list[events.Event]]:
    """State first, then events: a run seen terminal here has all of its events already committed, because the
    terminal ``runs`` update and the final event are written in one transaction."""
    with conn.transaction():
        row = conn.execute("SELECT state FROM runs WHERE run_id = %s", (run_id,)).fetchone()
        if row is None:
            raise LookupError(f"run {run_id} vanished")
        return str(row["state"]), events.backlog(conn, run_id, after, BATCH)


def _close_when_idle(conn: Conn, busy: threading.Lock) -> None:
    with busy:
        conn.close()


def _release(conn: Conn, busy: threading.Lock) -> None:
    """Close ``conn`` once no poll is using it. Cancelling ``await asyncio.to_thread(_poll, ...)`` (a client
    disconnect) does not stop the worker thread, and closing a libpq connection under a running query is a
    use-after-free (an access violation in the M11 coverage run). Idle: close now. Busy: a helper thread closes it
    as soon as the in-flight query returns, so the event loop never blocks on Postgres."""
    if busy.acquire(blocking=False):
        try:
            conn.close()
        finally:
            busy.release()
    else:
        threading.Thread(target=_close_when_idle, args=(conn, busy), name="sse-close", daemon=True).start()


async def stream(dsn: str, run_id: UUID, after: int, *, poll_s: float = 0.25, keepalive_s: float = 15.0,
                 clock: Callable[[], float] = time.time) -> AsyncIterator[str]:
    conn = await asyncio.to_thread(connect, dsn, autocommit=True, retries=1)
    busy = threading.Lock()

    def poll(after: int) -> tuple[str, list[events.Event]]:
        with busy:
            return _poll(conn, run_id, after)

    try:
        yield OPENING
        last_sent = time.monotonic()
        while True:
            state, batch = await asyncio.to_thread(poll, after)
            for ev in batch:
                yield frame(ev)
                after = ev.seq
            if batch:
                last_sent = time.monotonic()
                if len(batch) == BATCH:
                    continue  # more backlog: do not sleep
            elif state in TERMINAL:
                yield end_frame(state)
                return
            if time.monotonic() - last_sent >= keepalive_s:
                yield keepalive_frame(clock())
                last_sent = time.monotonic()
            await asyncio.sleep(poll_s)
    finally:
        _release(conn, busy)
