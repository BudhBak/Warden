"""API bearer tokens for the WARDEN SaaS API (M5, docs/M5_PLAN.md §3.1).

A token is ``wdn_`` + 43 base64url characters (32 random bytes). Only ``sha256(token)`` is stored, so a database
leak does not leak usable tokens. 32 random bytes need no slow KDF: there is nothing to brute-force.

Revocation sets ``revoked_at`` (rows are kept for audit; ``warden_app`` has no DELETE on ``api_tokens``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from kernel.db.conn import Conn

PREFIX = "wdn_"
TOKEN_RE = re.compile(r"^wdn_[A-Za-z0-9_-]{43}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class TokenError(ValueError):
    """Bad token name, duplicate name, or unknown token."""


@dataclass(frozen=True)
class TokenInfo:
    token_id: uuid.UUID
    name: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None

    @property
    def active(self) -> bool:
        return self.revoked_at is None

    def to_json(self) -> dict[str, Any]:
        return {"name": self.name, "created_at": self.created_at.isoformat(),
                "last_used_at": None if self.last_used_at is None else self.last_used_at.isoformat(),
                "revoked": self.revoked_at is not None}


def digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


def mint() -> str:
    raw = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    return PREFIX + raw


def _row(r: Any) -> TokenInfo:
    return TokenInfo(token_id=r["token_id"], name=r["name"], created_at=r["created_at"],
                     last_used_at=r["last_used_at"], revoked_at=r["revoked_at"])


def create(conn: Conn, name: str) -> tuple[str, TokenInfo]:
    """Mint and store a token; returns ``(plaintext, info)``. The plaintext is shown once and never stored."""
    if not NAME_RE.fullmatch(name):
        raise TokenError("token name must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    token = mint()
    with conn.transaction():
        if conn.execute("SELECT 1 FROM api_tokens WHERE name = %s", (name,)).fetchone() is not None:
            raise TokenError(f"a token named {name!r} already exists")
        r = conn.execute("INSERT INTO api_tokens (token_id, name, token_sha256) VALUES (%s, %s, %s) "
                         "RETURNING token_id, name, created_at, last_used_at, revoked_at",
                         (uuid.uuid4(), name, digest(token))).fetchone()
    assert r is not None
    return token, _row(r)


def lookup(conn: Conn, token: str | None) -> TokenInfo | None:
    """The active token's info, or None (malformed, unknown or revoked). Constant-time on the hash compare."""
    if not token or not TOKEN_RE.fullmatch(token):
        return None
    d = digest(token)
    r = conn.execute("SELECT token_id, name, created_at, last_used_at, revoked_at, token_sha256 "
                     "FROM api_tokens WHERE token_sha256 = %s", (d,)).fetchone()
    if r is None or not hmac.compare_digest(bytes(r["token_sha256"]), d) or r["revoked_at"] is not None:
        return None
    return _row(r)


def touch(conn: Conn, token_id: uuid.UUID) -> None:
    conn.execute("UPDATE api_tokens SET last_used_at = now() WHERE token_id = %s", (token_id,))


def list_tokens(conn: Conn) -> list[TokenInfo]:
    rows = conn.execute("SELECT token_id, name, created_at, last_used_at, revoked_at "
                        "FROM api_tokens ORDER BY created_at").fetchall()
    return [_row(r) for r in rows]


def revoke(conn: Conn, name: str) -> TokenInfo:
    r = conn.execute("UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE name = %s "
                     "RETURNING token_id, name, created_at, last_used_at, revoked_at", (name,)).fetchone()
    if r is None:
        raise TokenError(f"no token named {name!r}")
    return _row(r)


def attribute_run(conn: Conn, run_id: uuid.UUID, name: str) -> None:
    """Record which token submitted a run (``runs.submitted_by``)."""
    conn.execute("UPDATE runs SET submitted_by = %s WHERE run_id = %s", (name, run_id))
