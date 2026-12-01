"""Blueprint §3.4 negative tests: tampering attempts AS warden_app (and, for the triggers, as a
superuser, which bypasses grants and therefore proves the triggers themselves)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import psycopg
import pytest
from psycopg.types.json import Jsonb

from kernel import events
from kernel.cert import jcs
from kernel.db.conn import Conn

pytestmark = pytest.mark.db


def _exec(c: Conn, stmt: str) -> None:
    """Run test-built SQL over a fixed table/statement set (bytes bypasses the LiteralString type)."""
    c.execute(stmt.encode())


def _seed_event(c: Conn, run_id: uuid.UUID) -> None:
    events.append(c, run_id, "gate.result", {"gate": "seed", "ok": True})


def _seed_certificate(c: Conn, run_id: uuid.UUID) -> None:
    c.execute(
        "INSERT INTO certificates (cert_id, run_id, envelope, log_receipt) VALUES (%s, %s, %s, %s)",
        (uuid.uuid4().bytes, run_id, Jsonb({"payloadType": "x"}), Jsonb({"seq": 1})),
    )


APPEND_ONLY = {
    "events": (_seed_event, "kind = 'verdict'"),
    "certificates": (_seed_certificate, "envelope = '{}'::jsonb"),
}


# --- as warden_app ------------------------------------------------------------------------------


@pytest.mark.parametrize("table", sorted(APPEND_ONLY))
def test_app_cannot_update_delete_truncate(app_conn: Conn, run_id: uuid.UUID, table: str) -> None:
    seed, assignment = APPEND_ONLY[table]
    seed(app_conn, run_id)
    statements = [
        f"UPDATE {table} SET {assignment}",
        f"DELETE FROM {table}",
        f"TRUNCATE {table}",
        f"TRUNCATE {table} CASCADE",
    ]
    for stmt in statements:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            _exec(app_conn, stmt)


@pytest.mark.parametrize("table", sorted(APPEND_ONLY))
def test_app_cannot_use_replica_mode_to_delete(app_conn: Conn, run_id: uuid.UUID, table: str) -> None:
    seed, _ = APPEND_ONLY[table]
    seed(app_conn, run_id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), app_conn.transaction():
        app_conn.execute("SET session_replication_role = replica")
        _exec(app_conn, f"DELETE FROM {table}")


@pytest.mark.parametrize("table", sorted(APPEND_ONLY))
def test_app_cannot_disable_triggers(app_conn: Conn, table: str) -> None:
    for stmt in (f"ALTER TABLE {table} DISABLE TRIGGER ALL", f"ALTER TABLE {table} DISABLE TRIGGER USER"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            _exec(app_conn, stmt)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        _exec(app_conn, f"DROP TABLE {table}")


def test_app_cannot_disable_named_event_triggers(app_conn: Conn) -> None:
    for trig in ("events_chain", "events_no_mutation", "events_no_truncate"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            _exec(app_conn, f"ALTER TABLE events DISABLE TRIGGER {trig}")
    for trig in ("certificates_no_mutation", "certificates_no_truncate"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            _exec(app_conn, f"ALTER TABLE certificates DISABLE TRIGGER {trig}")


def test_app_cannot_become_owner_or_create_objects(app_conn: Conn) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("SET ROLE warden_owner")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("CREATE TABLE public.evil (x int)")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("CREATE FUNCTION public.sha256(bytea) RETURNS bytea LANGUAGE sql AS 'SELECT $1'")


def test_app_cannot_read_or_write_chain_head(app_conn: Conn) -> None:
    for stmt in (
        "SELECT * FROM chain_head",
        "UPDATE chain_head SET seq = 0, head = '\\x00'",
        "DELETE FROM chain_head",
        "TRUNCATE chain_head",
        "INSERT INTO chain_head VALUES (2, 0, '\\x00')",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            _exec(app_conn, stmt)
    seq, head = events.chain_head(app_conn)  # the definer function is the only read path
    assert seq >= 0 and head


def test_app_supplied_chain_fields_are_overwritten(app_conn: Conn, run_id: uuid.UUID) -> None:
    head_seq, head = events.chain_head(app_conn)
    forged = b"\xde\xad" * 16
    row = app_conn.execute(
        "INSERT INTO events (seq, run_id, kind, payload, payload_hash, prev_hash, entry_hash, created_at) "
        "VALUES (%s, %s, 'verdict', %s, %s, %s, %s, %s) "
        "RETURNING seq, payload_hash, prev_hash, entry_hash, created_at",
        (10**12, run_id, Jsonb({"v": "PASS"}), forged, forged, forged, datetime(2000, 1, 1, tzinfo=UTC)),
    ).fetchone()
    assert row is not None
    assert row["seq"] != 10**12
    assert row["seq"] > head_seq
    ph = jcs.digest({"v": "PASS"})
    assert bytes(row["payload_hash"]) == ph
    assert bytes(row["prev_hash"]) != forged
    assert bytes(row["entry_hash"]) == events.entry_hash(bytes(row["prev_hash"]), ph)
    assert row["created_at"].year >= 2025


def test_app_cannot_upsert_events_on_conflict(app_conn: Conn, run_id: uuid.UUID) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute(
            "INSERT INTO events (run_id, kind, payload) VALUES (%s, 'verdict', '{}') "
            "ON CONFLICT (seq) DO UPDATE SET payload = '{\"x\":1}'",
            (run_id,),
        )


def test_float_payload_is_rejected_in_db_and_in_python(app_conn: Conn, run_id: uuid.UUID) -> None:
    with pytest.raises(psycopg.errors.InvalidParameterValue):
        app_conn.execute(
            "INSERT INTO events (run_id, kind, payload) VALUES (%s, 'verdict', '{\"score\": 0.5}')",
            (run_id,),
        )
    with pytest.raises(jcs.JCSError):
        events.append(app_conn, run_id, "verdict", {"score": 0.5})


def test_unknown_kind_is_rejected_in_db_and_in_python(app_conn: Conn, run_id: uuid.UUID) -> None:
    with pytest.raises(psycopg.errors.CheckViolation):
        app_conn.execute("INSERT INTO events (run_id, kind, payload) VALUES (%s, 'evil', '{}')", (run_id,))
    with pytest.raises(events.EventError):
        events.append(app_conn, run_id, "evil", {})


# --- X7 verdict lattice ---------------------------------------------------------------------------


def _verdict(c: Conn, digest: bytes) -> dict[str, object]:
    row = c.execute("SELECT worst, attempts FROM patch_verdicts WHERE patch_digest = %s", (digest,)).fetchone()
    assert row is not None
    return dict(row)


def _record(c: Conn, digest: bytes, verdict: str) -> str:
    row = c.execute("SELECT warden_record_verdict(%s, %s) AS w", (digest, verdict)).fetchone()
    assert row is not None
    return str(row["w"])


def test_worst_of_attempts_lattice(app_conn: Conn) -> None:
    d = uuid.uuid4().bytes
    assert _record(app_conn, d, "PASS") == "PASS"
    assert _record(app_conn, d, "DEGRADED") == "DEGRADED"
    assert _record(app_conn, d, "PASS") == "DEGRADED"
    assert _record(app_conn, d, "FAIL") == "FAIL"
    assert _record(app_conn, d, "INCONCLUSIVE") == "FAIL"
    assert _record(app_conn, d, "TAMPER") == "TAMPER"
    for v in ("PASS", "DEGRADED", "INCONCLUSIVE", "FAIL"):
        assert _record(app_conn, d, v) == "TAMPER"  # TAMPER poisons the digest permanently
    assert _verdict(app_conn, d) == {"worst": "TAMPER", "attempts": 10}


def test_app_downgrade_of_patch_verdicts_is_impossible(app_conn: Conn) -> None:
    d = uuid.uuid4().bytes
    _record(app_conn, d, "FAIL")
    app_conn.execute("UPDATE patch_verdicts SET worst = 'PASS', attempts = 0 WHERE patch_digest = %s", (d,))
    assert _verdict(app_conn, d) == {"worst": "FAIL", "attempts": 2}
    other = uuid.uuid4().bytes
    app_conn.execute("UPDATE patch_verdicts SET patch_digest = %s, worst = 'PASS' WHERE patch_digest = %s", (other, d))
    assert _verdict(app_conn, d)["worst"] == "FAIL"
    assert app_conn.execute("SELECT 1 FROM patch_verdicts WHERE patch_digest = %s", (other,)).fetchone() is None
    app_conn.execute(
        "INSERT INTO patch_verdicts VALUES (%s, 'PASS', 0) "
        "ON CONFLICT (patch_digest) DO UPDATE SET worst = 'PASS', attempts = 0",
        (d,),
    )
    assert _verdict(app_conn, d) == {"worst": "FAIL", "attempts": 4}
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("DELETE FROM patch_verdicts WHERE patch_digest = %s", (d,))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("TRUNCATE patch_verdicts")


def test_fresh_insert_cannot_forge_attempts_and_bad_labels_fail(app_conn: Conn) -> None:
    d = uuid.uuid4().bytes
    app_conn.execute("INSERT INTO patch_verdicts VALUES (%s, 'PASS', 99)", (d,))
    assert _verdict(app_conn, d) == {"worst": "PASS", "attempts": 1}
    with pytest.raises(psycopg.errors.InvalidParameterValue):
        _record(app_conn, uuid.uuid4().bytes, "GREAT")


# --- journal / checkpoints as warden_app ---------------------------------------------------------


def test_app_cannot_rewrite_finished_steps_or_delete_them(app_conn: Conn, run_id: uuid.UUID) -> None:
    from kernel.journal import Journal

    Journal(app_conn, run_id).run_step("s/1", {"i": 1}, lambda: {"out": 1})
    with pytest.raises(psycopg.errors.RaiseException):
        app_conn.execute(
            "UPDATE steps SET output_json = '{\"out\": 2}' WHERE run_id = %s AND step_key = 's/1'", (run_id,)
        )
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("DELETE FROM steps WHERE run_id = %s", (run_id,))


def test_checkpoints_are_append_only(app_conn: Conn, admin_conn: Conn) -> None:
    size = 10**9 + uuid.uuid4().int % 10**6
    app_conn.execute("INSERT INTO checkpoints (size, root, note) VALUES (%s, '\\x01', 'n')", (size,))
    for stmt in ("UPDATE checkpoints SET note = 'x'", "DELETE FROM checkpoints", "TRUNCATE checkpoints"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            _exec(app_conn, stmt)
        with pytest.raises(psycopg.errors.RaiseException):
            _exec(admin_conn, stmt)


# --- triggers hold even for a superuser (grants are bypassed, so only the triggers stop it) -------


@pytest.mark.parametrize("table", sorted(APPEND_ONLY))
def test_triggers_stop_even_superuser(app_conn: Conn, admin_conn: Conn, run_id: uuid.UUID, table: str) -> None:
    seed, assignment = APPEND_ONLY[table]
    seed(app_conn, run_id)
    for stmt in (f"UPDATE {table} SET {assignment}", f"DELETE FROM {table}", f"TRUNCATE {table}"):
        with pytest.raises(psycopg.errors.RaiseException):
            _exec(admin_conn, stmt)
    with pytest.raises(psycopg.errors.RaiseException), admin_conn.transaction():
        admin_conn.execute("SET LOCAL session_replication_role = replica")
        _exec(admin_conn, f"DELETE FROM {table}")


def test_chain_head_guard_stops_owner_and_superuser(admin_conn: Conn) -> None:
    for stmt in (
        "UPDATE chain_head SET seq = seq + 1",
        "UPDATE chain_head SET head = '\\x00'",
        "DELETE FROM chain_head",
        "TRUNCATE chain_head",
    ):
        with pytest.raises(psycopg.errors.RaiseException):
            _exec(admin_conn, stmt)
        with pytest.raises(psycopg.errors.RaiseException), admin_conn.transaction():
            admin_conn.execute("SET LOCAL ROLE warden_owner")
            _exec(admin_conn, stmt)


def test_replica_mode_superuser_insert_is_still_chained(admin_conn: Conn, run_id: uuid.UUID) -> None:
    with admin_conn.transaction():
        admin_conn.execute("SET LOCAL session_replication_role = replica")
        row = admin_conn.execute(
            "INSERT INTO events (seq, run_id, kind, payload, payload_hash, prev_hash, entry_hash) "
            "VALUES (1, %s, 'verdict', '{}', '\\x00', '\\x00', '\\x00') RETURNING seq, payload_hash",
            (run_id,),
        ).fetchone()
    assert row is not None
    assert row["seq"] > 1
    assert bytes(row["payload_hash"]) == jcs.digest({})
