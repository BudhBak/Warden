"""Schema shape, migration, in-DB JCS, and connection hygiene."""

from __future__ import annotations

import hashlib

import psycopg
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from psycopg.types.json import Jsonb

from kernel.cert.jcs import MAX_SAFE_INT, canonicalize
from kernel.db import conn as dbconn
from kernel.db.conn import (
    AuthenticationFailed,
    ConfigError,
    Conn,
    DatabaseUnavailable,
    backoff_delay,
    connect,
)
from kernel.db.migrate import MigrationError, migrate
from tests.conftest import WardenDB

TABLES = {"runs", "patch_verdicts", "run_patch_verdicts", "steps", "chain_head", "events", "certificates",
          "checkpoints"}

TRICKY_STRINGS = [
    "",
    "plain",
    'quote " inside',
    "back\\slash",
    "\b\f\n\r\t",
    "".join(chr(c) for c in range(1, 0x20)),
    "\x7f del and \x80\x9f C1",
    "/ solidus is not escaped",
    "café 日本語",
    "emoji \U0001f600 \U0001f9d1‍\U0001f4bb",
    "bidi ‮ override ⁦ isolate ​ zwsp ﻿ bom",
    "line sep   para sep  ",
    "\U0010ffff max code point",
]


def db_jcs(c: Conn, value: object) -> str:
    row = c.execute("SELECT warden_jcs(%s) AS j", (Jsonb(value),)).fetchone()
    assert row is not None
    return str(row["j"])


# --- migration --------------------------------------------------------------------------------


@pytest.mark.db
def test_tables_exist_and_are_owned_by_warden_owner(admin_conn: Conn) -> None:
    rows = admin_conn.execute("SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public'").fetchall()
    owners = {r["tablename"]: r["tableowner"] for r in rows}
    assert TABLES <= owners.keys()
    assert {owners[t] for t in TABLES} == {"warden_owner"}


@pytest.mark.db
def test_functions_are_owned_by_warden_owner_and_definers_pin_search_path(admin_conn: Conn) -> None:
    rows = admin_conn.execute(
        "SELECT p.proname, pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.proconfig "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "WHERE n.nspname = 'public'"
    ).fetchall()
    assert rows
    for r in rows:
        assert r["owner"] == "warden_owner", r["proname"]
        assert r["proconfig"] and any(c.startswith("search_path=") for c in r["proconfig"]), r["proname"]
    definers = {r["proname"] for r in rows if r["prosecdef"]}
    assert definers == {"warden_events_chain", "warden_chain_head"}


@pytest.mark.db
def test_all_guard_triggers_are_enable_always(admin_conn: Conn) -> None:
    rows = admin_conn.execute(
        "SELECT c.relname, t.tgname, t.tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
        "WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace"
    ).fetchall()
    by_table: dict[str, set[str]] = {}
    for r in rows:
        assert r["tgenabled"] == "A", (r["relname"], r["tgname"])
        by_table.setdefault(r["relname"], set()).add(r["tgname"])
    assert by_table["events"] == {"events_chain", "events_no_mutation", "events_no_truncate"}
    assert by_table["certificates"] == {"certificates_no_mutation", "certificates_no_truncate"}
    assert by_table["chain_head"] == {"chain_head_guard", "chain_head_no_truncate"}
    assert {"checkpoints", "patch_verdicts", "steps"} <= by_table.keys()
    assert by_table["run_patch_verdicts"] == {"run_patch_verdicts_guard", "run_patch_verdicts_no_truncate"}


@pytest.mark.db
def test_app_privileges_are_least_privilege(admin_conn: Conn) -> None:
    def has(table: str, priv: str) -> bool:
        row = admin_conn.execute(
            "SELECT has_table_privilege('warden_app', %s, %s) AS ok", (f"public.{table}", priv)
        ).fetchone()
        assert row is not None
        return bool(row["ok"])

    for t in ("runs", "steps", "patch_verdicts", "run_patch_verdicts"):
        assert has(t, "SELECT") and has(t, "INSERT") and has(t, "UPDATE")
        assert not has(t, "DELETE") and not has(t, "TRUNCATE")
    for t in ("events", "certificates", "checkpoints"):
        assert has(t, "SELECT") and has(t, "INSERT")
        assert not has(t, "UPDATE") and not has(t, "DELETE") and not has(t, "TRUNCATE")
    for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
        assert not has("chain_head", p)
    row = admin_conn.execute(
        "SELECT has_schema_privilege('warden_app', 'public', 'CREATE') AS app_create, "
        "pg_has_role('warden_app', 'warden_owner', 'MEMBER') AS app_is_owner"
    ).fetchone()
    assert row == {"app_create": False, "app_is_owner": False}


@pytest.mark.db
def test_migration_is_idempotent(warden_db: WardenDB, app_conn: Conn) -> None:
    from kernel.events import chain_head

    before = chain_head(app_conn)
    migrate(warden_db.admin_dsn, warden_db.app_password)
    assert chain_head(app_conn) == before


def test_migrate_rejects_empty_password() -> None:
    with pytest.raises(MigrationError):
        migrate("postgresql://unused", "")


# --- warden_jcs vs kernel.cert.jcs --------------------------------------------------------------


@pytest.mark.db
@pytest.mark.parametrize("s", TRICKY_STRINGS)
def test_warden_jcs_strings_match_python(app_conn: Conn, s: str) -> None:
    obj = {"s": s, "list": [s, {"k": s}]}
    assert db_jcs(app_conn, obj) == canonicalize(obj).decode("utf-8")
    assert db_jcs(app_conn, s) == canonicalize(s).decode("utf-8")


@pytest.mark.db
def test_warden_jcs_corpus_matches_python(app_conn: Conn) -> None:
    corpus: list[object] = [
        None,
        True,
        False,
        0,
        -1,
        MAX_SAFE_INT,
        -MAX_SAFE_INT,
        [],
        {},
        [[], {}, [None]],
        {"b": 1, "a": 2, "aa": 3, "A": 4, "_": 5, "": 6, "a b": 7},
        {"é": 1, "e": 2, "z": 3, "Ā": 4, "퟿": 5},
        {"nested": {"z": [1, 2, {"y": "x", "x": "y"}], "a": None}},
        {"kind": "gate.result", "seq": 12, "ok": True, "detail": {"preview": "a\\u202Eb"}},
    ]
    for obj in corpus:
        assert db_jcs(app_conn, obj) == canonicalize(obj).decode("utf-8"), obj


_json_scalars = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-MAX_SAFE_INT, max_value=MAX_SAFE_INT)
    | st.text(alphabet=st.characters(exclude_categories=["Cs"], exclude_characters="\x00"), max_size=12)
)
_json_keys = st.text(alphabet=st.characters(min_codepoint=1, max_codepoint=0xD7FF), max_size=6)
_json_values = st.recursive(
    _json_scalars,
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(_json_keys, inner, max_size=4),
    max_leaves=16,
)


@pytest.mark.db
# The connection fixture is deliberately shared across examples (it is stateless for this test).
@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(value=_json_values)
def test_warden_jcs_property_matches_python(app_conn: Conn, value: object) -> None:
    assert db_jcs(app_conn, value) == canonicalize(value).decode("utf-8")


@pytest.mark.db
@pytest.mark.parametrize(
    "literal",
    ['{"a": 1.5}', '{"a": 1.0}', "[0.001]", '{"a": -0.0}', "1e-3", "9007199254740992", "-9007199254740992"],
)
def test_warden_jcs_rejects_floats_and_unsafe_ints(app_conn: Conn, literal: str) -> None:
    with pytest.raises(psycopg.errors.InvalidParameterValue):
        app_conn.execute("SELECT warden_jcs(%s::jsonb)", (literal,))


@pytest.mark.db
@pytest.mark.parametrize("key", ["", "￿", "x\U0001f600"])
def test_warden_jcs_rejects_keys_outside_the_code_point_order_bound(app_conn: Conn, key: str) -> None:
    with pytest.raises(psycopg.errors.InvalidParameterValue):
        db_jcs(app_conn, {key: 1})


@pytest.mark.db
def test_warden_jcs_depth_limit_matches_python(app_conn: Conn) -> None:
    ok: object = 0
    for _ in range(64):
        ok = [ok]
    assert db_jcs(app_conn, ok) == canonicalize(ok).decode()
    with pytest.raises(psycopg.errors.InvalidParameterValue):
        db_jcs(app_conn, [ok])


@pytest.mark.db
def test_payload_hash_is_sha256_of_warden_jcs(app_conn: Conn, run_id: object) -> None:
    payload = {"z": "‮\n", "a": [1, -2, None]}
    row = app_conn.execute(
        "INSERT INTO events (run_id, kind, payload) VALUES (%s, 'gate.result', %s) RETURNING payload_hash",
        (run_id, Jsonb(payload)),
    ).fetchone()
    assert row is not None
    assert bytes(row["payload_hash"]) == hashlib.sha256(canonicalize(payload)).digest()


# --- connection hygiene -----------------------------------------------------------------------


def test_backoff_is_full_jitter_and_capped() -> None:
    for attempt in range(10):
        bound = min(4.0, 0.25 * 2**attempt)
        for _ in range(50):
            d = backoff_delay(attempt)
            assert 0.0 <= d <= bound
    with pytest.raises(ValueError):
        backoff_delay(-1)


def test_connect_retries_operational_errors_then_raises_typed_error() -> None:
    sleeps: list[float] = []
    with pytest.raises(DatabaseUnavailable):
        connect("postgresql://nobody@127.0.0.1:1/none", connect_timeout=2, sleep=sleeps.append)
    assert len(sleeps) == 5
    for i, d in enumerate(sleeps):
        assert 0.0 <= d <= min(4.0, 0.25 * 2**i)


@pytest.mark.db
def test_connect_does_not_retry_bad_password(warden_db: WardenDB) -> None:
    from psycopg.conninfo import make_conninfo

    sleeps: list[float] = []
    bad = make_conninfo(warden_db.app_dsn, password="definitely-wrong")
    with pytest.raises(AuthenticationFailed):
        connect(bad, sleep=sleeps.append)
    assert sleeps == []


@pytest.mark.db
def test_connect_returns_dict_rows(app_conn: Conn) -> None:
    assert app_conn.execute("SELECT 1 AS one").fetchone() == {"one": 1}


def test_connect_rejects_empty_dsn() -> None:
    with pytest.raises(ConfigError):
        connect("")


def test_dsn_env_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (dbconn.ENV_POOLED, dbconn.ENV_DIRECT, dbconn.ENV_ADMIN):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError):
        dbconn.pooled_dsn()
    with pytest.raises(ConfigError):
        dbconn.direct_dsn()
    with pytest.raises(ConfigError):
        dbconn.admin_dsn()

    monkeypatch.setenv(dbconn.ENV_POOLED, "postgresql://u@ep-cool-1-pooler.neon.tech/db")
    assert dbconn.pooled_dsn().endswith("/db")
    with pytest.raises(ConfigError):  # never LISTEN through PgBouncer
        dbconn.direct_dsn()
    monkeypatch.setenv(dbconn.ENV_DIRECT, "postgresql://u@ep-cool-1.neon.tech/db")
    assert dbconn.direct_dsn() == "postgresql://u@ep-cool-1.neon.tech/db"

    monkeypatch.delenv(dbconn.ENV_DIRECT)
    monkeypatch.setenv(dbconn.ENV_POOLED, "postgresql://u@localhost:5432/db")
    assert dbconn.direct_dsn() == "postgresql://u@localhost:5432/db"
    monkeypatch.setenv(dbconn.ENV_ADMIN, "postgresql://admin@localhost/db")
    assert dbconn.admin_dsn() == "postgresql://admin@localhost/db"
