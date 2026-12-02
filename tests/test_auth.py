"""API bearer tokens (docs/M5_PLAN.md §3.1): only hashes stored, revocation, least privilege."""

from __future__ import annotations

import hashlib
import uuid

import psycopg
import pytest

from kernel import auth
from kernel.db.conn import Conn

pytestmark = pytest.mark.db


def _name() -> str:
    return f"t-{uuid.uuid4().hex[:10]}"


def test_create_lookup_touch_revoke(app_conn: Conn) -> None:
    name = _name()
    token, info = auth.create(app_conn, name)
    assert auth.TOKEN_RE.fullmatch(token) and info.active and info.name == name
    stored = app_conn.execute("SELECT token_sha256 FROM api_tokens WHERE name = %s", (name,)).fetchone()
    assert stored is not None and bytes(stored["token_sha256"]) == hashlib.sha256(token.encode()).digest()
    assert token.encode() not in bytes(stored["token_sha256"])  # plaintext is never stored
    found = auth.lookup(app_conn, token)
    assert found is not None and found.token_id == info.token_id
    auth.touch(app_conn, info.token_id)
    assert next(t for t in auth.list_tokens(app_conn) if t.name == name).last_used_at is not None
    auth.revoke(app_conn, name)
    assert auth.lookup(app_conn, token) is None


@pytest.mark.parametrize("bad", [None, "", "wdn_short", "Bearer x", "wdn_" + "A" * 42 + "!", "x" * 47])
def test_malformed_tokens_never_hit_the_database(app_conn: Conn, bad: str | None) -> None:
    assert auth.lookup(app_conn, bad) is None


def test_unknown_token_and_bad_names(app_conn: Conn) -> None:
    assert auth.lookup(app_conn, auth.mint()) is None
    for bad in ("", "-lead", "has space", "x" * 65, "semi;colon"):
        with pytest.raises(auth.TokenError):
            auth.create(app_conn, bad)
    name = _name()
    auth.create(app_conn, name)
    with pytest.raises(auth.TokenError, match="already exists"):
        auth.create(app_conn, name)
    with pytest.raises(auth.TokenError):
        auth.revoke(app_conn, _name())


def test_app_role_cannot_delete_or_rewrite_hashes(app_conn: Conn) -> None:
    name = _name()
    auth.create(app_conn, name)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("DELETE FROM api_tokens WHERE name = %s", (name,))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("UPDATE api_tokens SET token_sha256 = %s WHERE name = %s", (b"\0" * 32, name))


def test_attribute_run(app_conn: Conn, run_id: uuid.UUID) -> None:
    auth.attribute_run(app_conn, run_id, "ci-bot")
    r = app_conn.execute("SELECT submitted_by FROM runs WHERE run_id = %s", (run_id,)).fetchone()
    assert r is not None and r["submitted_by"] == "ci-bot"
