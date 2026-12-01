"""Durable step journal (blueprint §3.11; the Stripe/Brandur recovery-point pattern).

* A step's ``fn`` runs **at least once**; its result is **applied exactly once**: the first
  ``UPDATE ... SET status='finished' ... WHERE status <> 'finished'`` wins and every later caller
  (replay, a resumed worker, a racing duplicate) gets the stored ``output_json``.
* Replay checks ``input_hash = sha256(JCS(input))``; a different input under the same step key
  raises :class:`NondeterminismError`.
* A step found ``started`` (the process died mid-step) or ``failed`` is re-executed.
* ``fork_from`` implements "replay from step N forks a new run_id".

The Journal owns transaction boundaries on its connection: each phase commits before ``fn`` runs
(the ``started`` marker must be durable), so the connection must not be inside a caller's
transaction. Autocommit connections are the natural fit.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Final
from uuid import UUID, uuid4

from psycopg import pq
from psycopg.types.json import Jsonb

from kernel import events
from kernel.cert import jcs
from kernel.db.conn import Conn

FORK_STATE: Final = "INTAKE"


class JournalError(RuntimeError):
    """Misuse of the journal or an inconsistent journal row."""


class NondeterminismError(JournalError):
    """A replayed step was called with a different input than the recorded one."""


def _require_idle(conn: Conn) -> None:
    status = conn.info.transaction_status
    if status != pq.TransactionStatus.IDLE:
        raise JournalError(f"journal needs a connection outside any transaction (status={status.name})")


class Journal:
    def __init__(self, conn: Conn, run_id: UUID) -> None:
        self.conn = conn
        self.run_id = run_id

    def run_step(self, step_key: str, input_obj: Any, fn: Callable[[], Any]) -> Any:
        """Run ``fn`` under ``step_key`` unless its result is already journalled."""
        if not step_key:
            raise JournalError("step_key must be non-empty")
        input_hash = jcs.digest(input_obj)
        _require_idle(self.conn)
        conn = self.conn

        with conn.transaction():
            inserted = conn.execute(
                "INSERT INTO steps (run_id, step_key, status, input_hash) VALUES (%s, %s, 'started', %s) "
                "ON CONFLICT (run_id, step_key) DO NOTHING RETURNING attempt",
                (self.run_id, step_key, input_hash),
            ).fetchone()
            if inserted is not None:
                attempt = int(inserted["attempt"])
                resumed_from = None
            else:
                row = conn.execute(
                    "SELECT status, attempt, input_hash, output_json FROM steps "
                    "WHERE run_id = %s AND step_key = %s FOR UPDATE",
                    (self.run_id, step_key),
                ).fetchone()
                if row is None:
                    raise JournalError(f"step {step_key!r} vanished")  # impossible: no DELETE grant
                if bytes(row["input_hash"]) != input_hash:
                    raise NondeterminismError(
                        f"step {step_key!r} replayed with input {input_hash.hex()} "
                        f"but journalled with {bytes(row['input_hash']).hex()}"
                    )
                if row["status"] == "finished":
                    return row["output_json"]
                resumed_from = str(row["status"])
                if resumed_from == "started":
                    # The previous executor died mid-step: this is a new attempt.
                    attempt = int(row["attempt"]) + 1
                else:
                    # 'failed' already advanced attempt to the next attempt number.
                    attempt = int(row["attempt"])
                conn.execute(
                    "UPDATE steps SET status = 'started', attempt = %s, started_at = now() "
                    "WHERE run_id = %s AND step_key = %s AND status <> 'finished'",
                    (attempt, self.run_id, step_key),
                )
            payload: dict[str, Any] = {
                "step_key": step_key,
                "attempt": attempt,
                "input_sha256": input_hash.hex(),
            }
            if resumed_from is not None:
                payload["resumed_from"] = resumed_from
            events.append(conn, self.run_id, "step.started", payload)

        try:
            result = fn()
            output_sha256 = jcs.digest(result).hex()  # results live in WARDEN's JSON domain
        except Exception as exc:
            self._mark_failed(step_key, attempt, exc)
            raise

        with conn.transaction():
            done = conn.execute(
                "UPDATE steps SET status = 'finished', output_json = %s, finished_at = now() "
                "WHERE run_id = %s AND step_key = %s AND status <> 'finished' RETURNING output_json",
                (Jsonb(result), self.run_id, step_key),
            ).fetchone()
            if done is None:
                # Someone else applied a result first; theirs is the one and only result.
                stored = conn.execute(
                    "SELECT output_json FROM steps WHERE run_id = %s AND step_key = %s",
                    (self.run_id, step_key),
                ).fetchone()
                if stored is None:
                    raise JournalError(f"step {step_key!r} vanished")
                return stored["output_json"]
            events.append(
                conn,
                self.run_id,
                "step.finished",
                {"step_key": step_key, "attempt": attempt, "status": "finished", "output_sha256": output_sha256},
            )
            return done["output_json"]

    def _mark_failed(self, step_key: str, attempt: int, exc: Exception) -> None:
        conn = self.conn
        if conn.info.transaction_status != pq.TransactionStatus.IDLE:
            conn.rollback()  # fn may have left work on this connection; it must not leak in
        with conn.transaction():
            row = conn.execute(
                "UPDATE steps SET status = 'failed', attempt = attempt + 1 "
                "WHERE run_id = %s AND step_key = %s AND status = 'started' RETURNING attempt",
                (self.run_id, step_key),
            ).fetchone()
            if row is not None:
                events.append(
                    conn,
                    self.run_id,
                    "step.finished",
                    {
                        "step_key": step_key,
                        "attempt": attempt,
                        "status": "failed",
                        "error_type": type(exc).__name__,
                        "error": events.escape_preview(str(exc)),
                    },
                )

    def recovery_point(self, step_key: str) -> str | None:
        """The recovery point recorded for ``step_key`` (None if unset or no such step)."""
        _require_idle(self.conn)
        with self.conn.transaction():
            row = self.conn.execute(
                "SELECT recovery_point FROM steps WHERE run_id = %s AND step_key = %s",
                (self.run_id, step_key),
            ).fetchone()
        return None if row is None else row["recovery_point"]

    def set_recovery_point(self, step_key: str, point: str) -> None:
        """Record progress inside an unfinished step so a re-execution can resume from it."""
        _require_idle(self.conn)
        with self.conn.transaction():
            cur = self.conn.execute(
                "UPDATE steps SET recovery_point = %s WHERE run_id = %s AND step_key = %s AND status <> 'finished'",
                (point, self.run_id, step_key),
            )
            if cur.rowcount != 1:
                raise JournalError(f"step {step_key!r} is missing or already finished")


def fork_from(conn: Conn, run_id: UUID, upto_step_key: str, *, state: str = FORK_STATE) -> UUID:
    """Fork ``run_id`` into a new run carrying its finished steps up to ``upto_step_key``.

    The fork starts in ``state`` (INTAKE by default) with zeroed strikes/resamples and no lease:
    re-driving it replays the copied steps from the journal (``fn`` is not called for them) and
    executes everything after step N afresh.
    """
    _require_idle(conn)
    with conn.transaction():
        target = conn.execute(
            "SELECT step_no, status FROM steps WHERE run_id = %s AND step_key = %s",
            (run_id, upto_step_key),
        ).fetchone()
        if target is None:
            raise JournalError(f"run {run_id} has no step {upto_step_key!r}")
        if target["status"] != "finished":
            raise JournalError(f"step {upto_step_key!r} is {target['status']}, not finished")
        new_run_id = uuid4()
        created = conn.execute(
            "INSERT INTO runs (run_id, repo_url, base_commit, task_digest, policy_digest, chaos_seed, state) "
            "SELECT %s, repo_url, base_commit, task_digest, policy_digest, chaos_seed, %s "
            "FROM runs WHERE run_id = %s RETURNING run_id",
            (new_run_id, state, run_id),
        ).fetchone()
        if created is None:
            raise JournalError(f"run {run_id} does not exist")
        copied = conn.execute(
            "INSERT INTO steps (run_id, step_key, attempt, status, input_hash, output_json, "
            "recovery_point, started_at, finished_at) "
            "SELECT %s, step_key, attempt, status, input_hash, output_json, recovery_point, "
            "started_at, finished_at FROM steps "
            "WHERE run_id = %s AND status = 'finished' AND step_no <= %s ORDER BY step_no",
            (new_run_id, run_id, target["step_no"]),
        ).rowcount
        events.append(
            conn,
            new_run_id,
            "fsm.transition",
            {
                "event": "fork",
                "from_run": str(run_id),
                "upto_step": upto_step_key,
                "copied_steps": copied,
                "to": state,
            },
        )
    return new_run_id
