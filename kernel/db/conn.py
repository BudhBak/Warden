"""Postgres connections with Neon hygiene (blueprint §3.4).

* ``WARDEN_DATABASE_URL``         pooled DSN (PgBouncer, transaction mode) for request work.
* ``WARDEN_DATABASE_URL_DIRECT``  direct DSN for LISTEN/NOTIFY, migrations and advisory locks.
                                  PgBouncer in transaction mode silently drops LISTEN, so a
                                  Neon ``-pooler`` host is never used as a fallback for it.
* ``WARDEN_ADMIN_DATABASE_URL``   admin DSN used only by :mod:`kernel.db.migrate`.

Every connection uses a 10 s connect timeout and up to 5 retries with full-jitter exponential
backoff (base 0.25 s, cap 4 s). Only :class:`psycopg.OperationalError` is retried, and never an
authentication / missing-database failure, which a retry cannot fix.
"""

from __future__ import annotations

import os
import secrets
import time
from collections.abc import Callable
from typing import Final
from urllib.parse import urlsplit

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import DictRow, dict_row

type Conn = psycopg.Connection[DictRow]

ENV_POOLED: Final = "WARDEN_DATABASE_URL"
ENV_DIRECT: Final = "WARDEN_DATABASE_URL_DIRECT"
ENV_ADMIN: Final = "WARDEN_ADMIN_DATABASE_URL"

CONNECT_TIMEOUT_S: Final = 10
MAX_RETRIES: Final = 5
BACKOFF_BASE_S: Final = 0.25
BACKOFF_CAP_S: Final = 4.0

# invalid_authorization_specification, invalid_password, invalid_catalog_name, insufficient_privilege
_NON_RETRYABLE_SQLSTATES: Final = frozenset({"28000", "28P01", "3D000", "42501"})

_rng = secrets.SystemRandom()


class DatabaseError(Exception):
    """Base class for WARDEN database-layer errors."""


class ConfigError(DatabaseError):
    """A required DSN environment variable is missing or unusable."""


class DatabaseUnavailable(DatabaseError):
    """The server could not be reached within the retry budget."""


class AuthenticationFailed(DatabaseError):
    """The server rejected the credentials or the database name (not retried)."""


def backoff_delay(attempt: int) -> float:
    """Full-jitter backoff: uniform(0, min(cap, base * 2**attempt))."""
    if attempt < 0:
        raise ValueError("attempt must be >= 0")
    return _rng.uniform(0.0, min(BACKOFF_CAP_S, BACKOFF_BASE_S * (2**attempt)))


def connect(
    dsn: str,
    *,
    autocommit: bool = False,
    retries: int = MAX_RETRIES,
    connect_timeout: int = CONNECT_TIMEOUT_S,
    sleep: Callable[[float], None] = time.sleep,
) -> Conn:
    """Open a psycopg 3 connection with ``row_factory=dict_row``.

    Raises :class:`AuthenticationFailed` immediately for credential / database-name errors and
    :class:`DatabaseUnavailable` once ``retries`` retries (``retries + 1`` attempts) are spent.
    """
    if not dsn:
        raise ConfigError("empty DSN")
    if retries < 0:
        raise ValueError("retries must be >= 0")
    last: psycopg.OperationalError | None = None
    for attempt in range(retries + 1):
        try:
            return psycopg.connect(
                dsn,
                autocommit=autocommit,
                row_factory=dict_row,
                connect_timeout=connect_timeout,
            )
        except psycopg.OperationalError as exc:
            if exc.sqlstate in _NON_RETRYABLE_SQLSTATES or _is_auth_failure(exc):
                raise AuthenticationFailed(str(exc)) from exc
            last = exc
            if attempt < retries:
                sleep(backoff_delay(attempt))
    raise DatabaseUnavailable(f"could not connect after {retries + 1} attempts: {last}") from last


def _is_auth_failure(exc: psycopg.OperationalError) -> bool:
    # libpq reports connection-time failures without a SQLSTATE on some versions; the server's
    # FATAL text for these cases is stable.
    msg = str(exc)
    return "password authentication failed" in msg or ("database" in msg and "does not exist" in msg)


def _env(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None


def pooled_dsn() -> str:
    """DSN for ordinary request work (may point at PgBouncer)."""
    dsn = _env(ENV_POOLED)
    if dsn is None:
        raise ConfigError(f"{ENV_POOLED} is not set")
    return dsn


def _is_neon_pooler(dsn: str) -> bool:
    if "://" in dsn:
        host = urlsplit(dsn).hostname or ""
    else:
        host = str(conninfo_to_dict(dsn).get("host") or "")
    return "-pooler" in host


def direct_dsn() -> str:
    """DSN for LISTEN, migrations and advisory locks (must not go through PgBouncer).

    Falls back to ``WARDEN_DATABASE_URL`` only when that is not a Neon ``-pooler`` host
    (e.g. a single local Postgres).
    """
    dsn = _env(ENV_DIRECT)
    if dsn is not None:
        return dsn
    pooled = _env(ENV_POOLED)
    if pooled is not None and not _is_neon_pooler(pooled):
        return pooled
    raise ConfigError(f"{ENV_DIRECT} is not set (and {ENV_POOLED} is a pooled endpoint or unset)")


def admin_dsn() -> str:
    """DSN of a role allowed to create roles and run migrations."""
    dsn = _env(ENV_ADMIN)
    if dsn is None:
        raise ConfigError(f"{ENV_ADMIN} is not set")
    return dsn
