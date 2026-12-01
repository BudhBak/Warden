"""Run leasing and the worker loop (blueprint §3.11).

The HTTP handler only inserts a run row (:func:`create_run`) and returns 202. Workers claim runs
with ``FOR UPDATE SKIP LOCKED`` and hold a lease (default 30 s) renewed by a heartbeat thread
on its own connection. If a worker dies, its lease expires and another worker claims the run
and resumes it from the journal. FastAPI ``BackgroundTasks`` is never used.

Lease clocks are the database's (``clock_timestamp()``), never the worker's.

The module-level functions commit when the connection is idle or in autocommit mode; inside a
caller's open transaction they run as a savepoint and the caller commits.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from kernel import events
from kernel.cert import jcs
from kernel.db.conn import Conn, connect

log = logging.getLogger(__name__)

DEFAULT_LEASE_S: Final = 30.0


@dataclass(frozen=True, slots=True)
class RunRow:
    run_id: UUID
    repo_url: str
    base_commit: str
    task_digest: bytes
    policy_digest: bytes
    chaos_seed: int
    state: str
    strikes: int
    resamples: int
    lease_owner: str | None
    lease_until: datetime | None
    created_at: datetime
    ctx: dict[str, Any] = field(default_factory=dict)  # FSM RunCtx JSON (runs.ctx)
    patch_digest: bytes | None = None  # current attempt's patch digest (runs.patch_digest)


def _run(row: Mapping[str, Any]) -> RunRow:
    return RunRow(
        run_id=row["run_id"],
        repo_url=row["repo_url"],
        base_commit=row["base_commit"],
        task_digest=bytes(row["task_digest"]),
        policy_digest=bytes(row["policy_digest"]),
        chaos_seed=int(row["chaos_seed"]),
        state=row["state"],
        strikes=int(row["strikes"]),
        resamples=int(row["resamples"]),
        lease_owner=row["lease_owner"],
        lease_until=row["lease_until"],
        created_at=row["created_at"],
        ctx=dict(row["ctx"]),
        patch_digest=None if row["patch_digest"] is None else bytes(row["patch_digest"]),
    )


def _check_lease(owner: str, lease_seconds: float) -> None:
    if not owner:
        raise ValueError("owner must be non-empty")
    if lease_seconds <= 0:
        raise ValueError("lease_seconds must be > 0")


def create_run(
    conn: Conn,
    *,
    repo_url: str,
    base_commit: str,
    task_digest: bytes,
    policy_digest: bytes,
    chaos_seed: int = 0,
    state: str = "INTAKE",
    run_id: UUID | None = None,
) -> UUID:
    """Insert a new, unleased run and log its first ``fsm.transition``."""
    run_id = run_id or uuid4()
    with conn.transaction():
        conn.execute(
            "INSERT INTO runs (run_id, repo_url, base_commit, task_digest, policy_digest, chaos_seed, state) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (run_id, repo_url, base_commit, task_digest, policy_digest, chaos_seed, state),
        )
        events.append(conn, run_id, "fsm.transition", {"event": "create", "from": None, "to": state})
    return run_id


def get_run(conn: Conn, run_id: UUID) -> RunRow | None:
    with conn.transaction():
        row = conn.execute(
            "SELECT run_id, repo_url, base_commit, task_digest, policy_digest, chaos_seed, state, strikes, "
            "resamples, lease_owner, lease_until, created_at, ctx, patch_digest FROM runs WHERE run_id = %s",
            (run_id,),
        ).fetchone()
    return None if row is None else _run(row)


def claim(
    conn: Conn, owner: str, claimable_states: Collection[str], lease_seconds: float = DEFAULT_LEASE_S
) -> RunRow | None:
    """Lease the oldest run whose state is claimable and whose lease is absent or expired."""
    _check_lease(owner, lease_seconds)
    states = sorted(set(claimable_states))
    if not states:
        return None
    with conn.transaction():
        row = conn.execute(
            "WITH c AS ("
            "  SELECT run_id FROM runs"
            "  WHERE state = ANY(%s) AND (lease_until IS NULL OR lease_until < clock_timestamp())"
            "  ORDER BY created_at, run_id"
            "  LIMIT 1 FOR UPDATE SKIP LOCKED"
            ") "
            "UPDATE runs AS r SET lease_owner = %s, "
            "  lease_until = clock_timestamp() + make_interval(secs => %s) "
            "FROM c WHERE r.run_id = c.run_id "
            "RETURNING r.run_id, r.repo_url, r.base_commit, r.task_digest, r.policy_digest, r.chaos_seed, "
            "  r.state, r.strikes, r.resamples, r.lease_owner, r.lease_until, r.created_at, r.ctx, r.patch_digest",
            (states, owner, float(lease_seconds)),
        ).fetchone()
    return None if row is None else _run(row)


def heartbeat(conn: Conn, run_id: UUID, owner: str, lease_seconds: float = DEFAULT_LEASE_S) -> bool:
    """Extend the lease. False if it was lost (taken over, released, or already expired)."""
    _check_lease(owner, lease_seconds)
    with conn.transaction():
        cur = conn.execute(
            "UPDATE runs SET lease_until = clock_timestamp() + make_interval(secs => %s) "
            "WHERE run_id = %s AND lease_owner = %s AND lease_until >= clock_timestamp()",
            (float(lease_seconds), run_id, owner),
        )
        return cur.rowcount == 1


def release(conn: Conn, run_id: UUID, owner: str) -> None:
    """Drop the lease if ``owner`` still holds it (a no-op otherwise)."""
    with conn.transaction():
        conn.execute(
            "UPDATE runs SET lease_owner = NULL, lease_until = NULL WHERE run_id = %s AND lease_owner = %s",
            (run_id, owner),
        )


def update_run_state(
    conn: Conn,
    run_id: UUID,
    owner: str,
    ctx_json: Mapping[str, Any],
    state: str,
    strikes: int,
    resamples: int,
    patch_digest: bytes | None = None,
) -> bool:
    """Write the FSM RunCtx and its mirrored columns in one UPDATE, fenced by the lease.

    Succeeds only while ``owner`` holds a live lease (``lease_owner = owner AND lease_until >
    clock_timestamp()``); returns False otherwise and writes nothing. ``ctx_json`` must be in
    WARDEN's JSON domain (no floats), and where it carries ``state``/``strikes``/``resamples``
    they must equal the column values. ``patch_digest=None`` leaves the stored digest unchanged.
    """
    if not owner:
        raise ValueError("owner must be non-empty")
    if not isinstance(ctx_json, Mapping):
        raise ValueError("ctx_json must be a JSON object")
    ctx = dict(ctx_json)
    jcs.canonicalize(ctx)  # JCSError on floats / unsafe ints / non-JSON values
    for key, value in (("state", state), ("strikes", strikes), ("resamples", resamples)):
        if key in ctx and ctx[key] != value:
            raise ValueError(f"ctx_json[{key!r}]={ctx[key]!r} disagrees with {key}={value!r}")
    with conn.transaction():
        cur = conn.execute(
            "UPDATE runs SET ctx = %s, state = %s, strikes = %s, resamples = %s, "
            "patch_digest = COALESCE(%s, patch_digest) "
            "WHERE run_id = %s AND lease_owner = %s AND lease_until > clock_timestamp()",
            (Jsonb(ctx), state, strikes, resamples, patch_digest, run_id, owner),
        )
        return cur.rowcount == 1


def _holds_lease(conn: Conn, run_id: UUID, owner: str) -> RunRow | None:
    with conn.transaction():
        row = conn.execute(
            "SELECT run_id, repo_url, base_commit, task_digest, policy_digest, chaos_seed, state, strikes, "
            "resamples, lease_owner, lease_until, created_at, ctx, patch_digest FROM runs "
            "WHERE run_id = %s AND lease_owner = %s AND lease_until >= clock_timestamp()",
            (run_id, owner),
        ).fetchone()
    return None if row is None else _run(row)


type Advance = Callable[[Conn, RunRow], bool]


class Worker:
    """Poll loop: claim a run, call ``advance`` while it returns True, then release the lease.

    ``advance`` receives the worker's autocommit connection and the freshly re-read run row; it
    returns False when the run needs no more work from this worker (terminal or waiting). Before
    each call the worker re-checks that it still holds the lease; the heartbeat thread renews
    the lease every ``lease_seconds / 3`` on its own connection and flags loss, after which no
    further ``advance`` call is made. If ``advance`` raises, the lease is not released: it
    expires, which doubles as backoff before another worker retries the run.
    """

    def __init__(
        self,
        dsn: str,
        owner: str,
        claimable_states: Collection[str],
        advance: Advance,
        lease_seconds: float = DEFAULT_LEASE_S,
        *,
        poll_interval: float = 1.0,
    ) -> None:
        _check_lease(owner, lease_seconds)
        if poll_interval <= 0:
            raise ValueError("poll_interval must be > 0")
        self.dsn = dsn
        self.owner = owner
        self.claimable_states = frozenset(claimable_states)
        self.advance = advance
        self.lease_seconds = float(lease_seconds)
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self._conn: Conn | None = None

    def _connection(self) -> Conn:
        if self._conn is None or self._conn.closed or self._conn.broken:
            self._conn = connect(self.dsn, autocommit=True)
        return self._conn

    def _heartbeat_loop(self, run_id: UUID, lost: threading.Event, done: threading.Event) -> None:
        interval = self.lease_seconds / 3.0
        try:
            with connect(self.dsn, autocommit=True) as hconn:
                while not done.wait(interval):
                    if not heartbeat(hconn, run_id, self.owner, self.lease_seconds):
                        log.warning("worker %s lost the lease on run %s", self.owner, run_id)
                        lost.set()
                        return
        except Exception:
            log.exception("heartbeat for run %s failed; treating the lease as lost", run_id)
            lost.set()

    def run_once(self) -> bool:
        """Claim and advance at most one run. Returns True if a run was claimed."""
        conn = self._connection()
        run = claim(conn, self.owner, self.claimable_states, self.lease_seconds)
        if run is None:
            return False
        lost = threading.Event()
        done = threading.Event()
        hb = threading.Thread(
            target=self._heartbeat_loop,
            args=(run.run_id, lost, done),
            name=f"warden-heartbeat-{run.run_id}",
            daemon=True,
        )
        hb.start()
        clean = False
        try:
            while not lost.is_set() and not self._stop.is_set():
                current = _holds_lease(conn, run.run_id, self.owner)
                if current is None:
                    lost.set()
                    break
                if not self.advance(conn, current):
                    break
            clean = True
        finally:
            done.set()
            hb.join()
            if clean and not lost.is_set():
                release(conn, run.run_id, self.owner)
        return True

    def run(self) -> None:
        """Poll until :meth:`stop` is called."""
        try:
            while not self._stop.is_set():
                try:
                    claimed = self.run_once()
                except Exception:
                    log.exception("worker %s: run_once failed", self.owner)
                    self._close()
                    claimed = False
                if not claimed:
                    self._stop.wait(self.poll_interval)
        finally:
            self._close()

    def stop(self) -> None:
        """Ask the loop (and any in-flight run) to stop after the current ``advance`` call."""
        self._stop.set()

    def _close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
