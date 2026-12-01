"""Apply roles.sql then schema.sql in one transaction (blueprint §3.4).

roles.sql runs as the admin; schema.sql runs under ``SET LOCAL ROLE warden_owner`` so every
object it creates is owned by warden_owner. warden_app's password is bound with
``psycopg.sql.Literal``.

CLI: ``python -m kernel.db.migrate`` reads ``WARDEN_ADMIN_DATABASE_URL`` and
``WARDEN_APP_PASSWORD``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Final

import psycopg
from psycopg import sql

from kernel.db.conn import ConfigError, DatabaseError, admin_dsn, connect

ENV_APP_PASSWORD: Final = "WARDEN_APP_PASSWORD"  # noqa: S105 -- an env var *name*, not a secret
_HERE: Final = Path(__file__).resolve().parent
ROLES_SQL: Final = _HERE / "roles.sql"
SCHEMA_SQL: Final = _HERE / "schema.sql"

# Concurrent migrations into different databases of one cluster can collide on the
# cluster-global pg_authid rows ("tuple concurrently updated" / unique_violation).
_ATTEMPTS: Final = 3


class MigrationError(DatabaseError):
    """The migration could not be applied."""


def migrate(admin_dsn: str, app_password: str) -> None:
    """Create/refresh roles, set warden_app's password and apply the schema atomically."""
    if not app_password:
        raise MigrationError("app_password must be non-empty")
    roles = ROLES_SQL.read_bytes()
    schema = SCHEMA_SQL.read_bytes()
    set_pw = sql.SQL("ALTER ROLE warden_app WITH LOGIN PASSWORD {}").format(sql.Literal(app_password))
    last: Exception | None = None
    for _ in range(_ATTEMPTS):
        try:
            with connect(admin_dsn) as conn, conn.transaction():
                conn.execute(roles)
                conn.execute(set_pw)
                conn.execute("SET LOCAL ROLE warden_owner")
                conn.execute("SET LOCAL search_path = public")
                conn.execute(schema)
            return
        except (psycopg.errors.UniqueViolation, psycopg.errors.InternalError_) as exc:
            last = exc
            continue
        except psycopg.Error as exc:
            raise MigrationError(f"migration failed: {exc}") from exc
    raise MigrationError(f"migration failed after {_ATTEMPTS} attempts: {last}") from last


def main() -> int:
    try:
        dsn = admin_dsn()
        password = os.environ.get(ENV_APP_PASSWORD, "")
        if not password:
            raise ConfigError(f"{ENV_APP_PASSWORD} is not set")
        migrate(dsn, password)
    except DatabaseError as exc:
        print(f"warden migrate: {exc}", file=sys.stderr)
        return 1
    print("warden migrate: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
