"""Shared fixtures for the Postgres layer.

A session-scoped fresh database (``warden_test_<hex>``) is created on the server named by
``WARDEN_TEST_ADMIN_DSN``, migrated, and dropped at the end. DB tests FAIL (never skip) when the
server is unreachable: the fixture raises.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from kernel.db.conn import Conn, connect
from kernel.db.migrate import migrate

DEFAULT_ADMIN_DSN = "postgresql://postgres:wardenadmin@localhost:54329/postgres"


@dataclass(frozen=True)
class WardenDB:
    name: str
    admin_dsn: str  # superuser, connected to the test database
    app_dsn: str  # warden_app, connected to the test database
    app_password: str


@pytest.fixture(scope="session")
def server_admin_dsn() -> str:
    return os.environ.get("WARDEN_TEST_ADMIN_DSN", DEFAULT_ADMIN_DSN)


@pytest.fixture(scope="session")
def warden_db(server_admin_dsn: str) -> Iterator[WardenDB]:
    name = f"warden_test_{uuid.uuid4().hex[:12]}"
    password = os.environ.get("WARDEN_TEST_APP_PASSWORD", "warden-app-test-pw")
    with connect(server_admin_dsn, autocommit=True, retries=2) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        admin_dsn = make_conninfo(server_admin_dsn, dbname=name)
        migrate(admin_dsn, password)
        app_dsn = make_conninfo(server_admin_dsn, dbname=name, user="warden_app", password=password)
        yield WardenDB(name=name, admin_dsn=admin_dsn, app_dsn=app_dsn, app_password=password)
    finally:
        with connect(server_admin_dsn, autocommit=True, retries=2) as c:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def app_conn(warden_db: WardenDB) -> Iterator[Conn]:
    """Autocommit connection logged in AS warden_app."""
    with connect(warden_db.app_dsn, autocommit=True) as c:
        yield c


@pytest.fixture
def admin_conn(warden_db: WardenDB) -> Iterator[Conn]:
    """Autocommit superuser connection to the test database."""
    with connect(warden_db.admin_dsn, autocommit=True) as c:
        yield c


@pytest.fixture
def run_id(app_conn: Conn) -> uuid.UUID:
    """A fresh run (state INTAKE) owned by no worker."""
    from kernel.worker import create_run

    return create_run(
        app_conn,
        repo_url="https://example.invalid/repo.git",
        base_commit="0" * 40,
        task_digest=b"\x01" * 32,
        policy_digest=b"\x02" * 32,
    )


@pytest.fixture
def fresh_db(server_admin_dsn: str) -> Iterator[WardenDB]:
    """A database of its own for end-to-end tests: ``claim`` takes the oldest claimable run, so runs left
    behind by other tests in the shared session database would be picked first. Roles are cluster-global,
    so the app password must match the session fixture's."""
    name = f"warden_e2e_{uuid.uuid4().hex[:12]}"
    password = os.environ.get("WARDEN_TEST_APP_PASSWORD", "warden-app-test-pw")
    with connect(server_admin_dsn, autocommit=True, retries=2) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        admin_dsn = make_conninfo(server_admin_dsn, dbname=name)
        migrate(admin_dsn, password)
        app_dsn = make_conninfo(server_admin_dsn, dbname=name, user="warden_app", password=password)
        yield WardenDB(name=name, admin_dsn=admin_dsn, app_dsn=app_dsn, app_password=password)
    finally:
        with connect(server_admin_dsn, autocommit=True, retries=2) as c:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def fresh_conn(fresh_db: WardenDB) -> Iterator[Conn]:
    with connect(fresh_db.app_dsn, autocommit=True) as c:
        yield c
