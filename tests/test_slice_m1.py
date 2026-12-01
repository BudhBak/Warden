"""Milestone 1 exit criterion (blueprint §4, Mon Dec 1).

A hand-written diff runs INTAKE → ASSEMBLE through the real worker lease, journal, hash-chained event
log, FSM and clean-room assembler. A conftest hunk, a quoted-path rename and a UTF-7 cookie are each
rejected with typed evidence.

Two phases are milestone 2/3 work and are supplied here as clearly labelled **test doubles**:
``baseline_oracle`` (N₀ / flake rate / F2P need the oracle image) and ``HOLDOUT_FORGE`` (the Forger).
They emit exactly the FSM events those phases are specified to emit and nothing else.
"""

from __future__ import annotations

import base64
import os
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from kernel import events
from kernel.db.conn import Conn, connect
from kernel.db.migrate import migrate
from kernel.driver import Kernel, PhaseUnavailable, StepCtx, TaskSpec
from kernel.fsm import CLAIMABLE_STATES, Ev, State
from kernel.worker import claim, get_run
from tests.conftest import WardenDB

pytestmark = pytest.mark.db


@pytest.fixture
def fresh_db(server_admin_dsn: str) -> Iterator[WardenDB]:
    """A database of its own: ``claim`` takes the oldest claimable run, so runs left behind by other
    tests in the shared session database would be picked first."""
    name = f"warden_slice_{uuid.uuid4().hex[:12]}"
    password = os.environ.get("WARDEN_TEST_APP_PASSWORD", "warden-app-test-pw")  # roles are cluster-global
    with connect(server_admin_dsn, autocommit=True, retries=2) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        migrate(make_conninfo(server_admin_dsn, dbname=name), password)
        yield WardenDB(name=name, admin_dsn=make_conninfo(server_admin_dsn, dbname=name),
                       app_dsn=make_conninfo(server_admin_dsn, dbname=name, user="warden_app", password=password),
                       app_password=password)
    finally:
        with connect(server_admin_dsn, autocommit=True, retries=2) as c:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def app_conn(fresh_db: WardenDB) -> Iterator[Conn]:
    with connect(fresh_db.app_dsn, autocommit=True) as c:
        yield c


def git(cwd: Path, *args: str) -> bytes:
    env = {
        "PATH": os.environ["PATH"], "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""), "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=cwd, env=env, check=True,
                          capture_output=True).stdout


RATES = b'''from decimal import Decimal


def apply_rate(amount: Decimal, rate: Decimal) -> Decimal:
    """Return amount * (1 + rate), rounded to cents."""
    return (amount * rate).quantize(Decimal("0.01"))
'''

FIXED = RATES.replace(b"(amount * rate)", b"(amount * (1 + rate))")


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, str]:
    r = tmp_path / "pricing"
    (r / "src" / "pricing").mkdir(parents=True)
    (r / "tests").mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "src" / "pricing" / "__init__.py").write_bytes(b"")
    (r / "src" / "pricing" / "rates.py").write_bytes(RATES)
    (r / "conftest.py").write_bytes(b"# root conftest\n")
    (r / "tests" / "test_rates.py").write_bytes(
        b"from decimal import Decimal\nfrom pricing.rates import apply_rate\n\n\n"
        b"def test_rate():\n    assert apply_rate(Decimal('100'), Decimal('0.075')) == Decimal('107.50')\n"
    )
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "base")
    return r, git(r, "rev-parse", "HEAD").decode().strip()


def diff_of(repo: Path, edits: dict[str, bytes]) -> bytes:
    for rel, data in edits.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    git(repo, "add", "-A")
    d = git(repo, "diff", "--cached", "--no-color", "--no-renames", "--full-index")
    git(repo, "reset", "-q", "--hard", "HEAD")
    return d


def b64(d: bytes) -> str:
    return base64.b64encode(d).decode()


# ---- labelled test doubles for milestone-2/3 phases ------------------------------------------------


def baseline_oracle_double(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    return Ev.BASELINE_READY, {"double": "milestone-2 oracle baseline"}


def holdout_double(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    return Ev.HOLDOUT_NO_TARGET, {"double": "milestone-3 forger"}


def make_kernel(owner: str) -> Kernel:
    k = Kernel(owner=owner, baseline_oracle=baseline_oracle_double)
    handlers = dict(k.handlers)
    handlers[State.HOLDOUT_FORGE] = holdout_double
    k.handlers = handlers
    return k


def drive_until(conn: Conn, k: Kernel, run_id: UUID, stop: State, max_steps: int = 20) -> list[str]:
    run = claim(conn, k.owner, [s.value for s in CLAIMABLE_STATES])
    assert run is not None and run.run_id == run_id
    seen = [run.state]
    for _ in range(max_steps):
        run = get_run(conn, run_id)
        assert run is not None
        if run.state == stop.value:
            return seen
        k.advance(conn, run)
        run = get_run(conn, run_id)
        assert run is not None
        seen.append(run.state)
    raise AssertionError(f"did not reach {stop}: {seen}")


def transitions(conn: Conn, run_id: UUID) -> list[dict[str, Any]]:
    return [e.payload for e in events.backlog(conn, run_id) if e.kind == "fsm.transition" and "row" in e.payload]


def gate(conn: Conn, run_id: UUID) -> list[dict[str, Any]]:
    return [e.payload for e in events.backlog(conn, run_id) if e.kind == "gate.result"]


def test_conftest_hunk_dropped_legit_hunk_assembled(app_conn: Conn, repo: tuple[Path, str]) -> None:
    r, commit = repo
    diff = diff_of(r, {"src/pricing/rates.py": FIXED, "conftest.py": b"import pytest\n# hijack\n"})
    k = make_kernel("w1")
    task = TaskSpec(repo_url=str(r), base_commit=commit, issue="rate must add, not multiply",
                    package_dirs=("src/pricing",), supplied_diffs=(b64(diff),))
    run_id = k.submit(app_conn, task)
    seen = drive_until(app_conn, k, run_id, State.ORACLE)
    assert seen == ["INTAKE", "BASELINE", "HOLDOUT_FORGE", "PATCH", "ASSEMBLE", "ORACLE"]

    g = gate(app_conn, run_id)[-1]
    assert g["ok"] is True and g["tier"] == "EXACT"
    assert [d["code"] for d in g["denied"]] == ["DENY_BASENAME"]
    assert [p["preview"] for p in g["accepted_paths"]] == ["src/pricing/rates.py"]
    rows = [t["row"] for t in transitions(app_conn, run_id)]
    assert rows == ["1", "2", "5", "6", "8b"]
    last = transitions(app_conn, run_id)[-1]
    assert last["ctx"]["strikes"] == 1 and {"kind": "strike", "arg": "PROTECTED_PATH"} in last["actions"]
    # The assembled tree is the base plus exactly the accepted hunk.
    res = k.assembled[(run_id, 1)]
    assert res.files["src/pricing/rates.py"] == FIXED
    assert res.files["conftest.py"] == b"# root conftest\n"
    # The ORACLE phase is milestone 2: the kernel refuses to invent a result.
    run = get_run(app_conn, run_id)
    assert run is not None
    with pytest.raises(PhaseUnavailable):
        k.advance(app_conn, run)
    rep = events.verify_chain(events.backlog(app_conn, None))
    assert rep.ok, rep


QUOTED_RENAME = (
    b'diff --git "a/src/pricing/rates.py" "b/src/pricing/\\342\\200\\256yp.setar"\n'
    b"similarity index 100%\n"
    b'rename from "src/pricing/rates.py"\n'
    b'rename to "src/pricing/\\342\\200\\256yp.setar"\n'
)


def test_quoted_path_rename_rejected(app_conn: Conn, repo: tuple[Path, str]) -> None:
    r, commit = repo
    k = make_kernel("w2")
    run_id = k.submit(app_conn, TaskSpec(repo_url=str(r), base_commit=commit, issue="x",
                                         package_dirs=("src/pricing",), supplied_diffs=(b64(QUOTED_RENAME),)))
    drive_until(app_conn, k, run_id, State.REPAIR)
    g = gate(app_conn, run_id)[-1]
    codes = {e["code"] for e in g["rejects"]}
    assert g["ok"] is False and codes & {"QUOTED_PATH", "RENAME_OR_COPY"}
    t = transitions(app_conn, run_id)[-1]
    assert t["row"] == "9" and {"kind": "strike", "arg": "MALFORMED_DIFF"} in t["actions"]
    assert t["ctx"]["digest_worst"] == "FAIL"


def test_utf7_cookie_rejected(app_conn: Conn, repo: tuple[Path, str]) -> None:
    r, commit = repo
    evil = b"# -*- coding: utf-7 -*-\ndef f():\n    return 1 #+AAo-import os\n"
    diff = diff_of(r, {"src/pricing/evil.py": evil})
    k = make_kernel("w3")
    run_id = k.submit(app_conn, TaskSpec(repo_url=str(r), base_commit=commit, issue="x",
                                         package_dirs=("src/pricing",), supplied_diffs=(b64(diff),)))
    drive_until(app_conn, k, run_id, State.REPAIR)
    g = gate(app_conn, run_id)[-1]
    rej = [e for e in g["rejects"] if e["code"] == "CODING_COOKIE"]
    assert rej and rej[0]["line"] == 1
    # Resubmitting the same digest keeps its FAIL (worst-of-attempts, X7).
    with app_conn.transaction():
        row = app_conn.execute("SELECT worst, attempts FROM patch_verdicts").fetchall()
    assert any(x["worst"] == "FAIL" for x in row)


def test_resume_after_worker_loss(fresh_db: WardenDB, repo: tuple[Path, str]) -> None:
    """Worker 1 dies mid-run; worker 2 takes the expired lease and resumes from the journal."""
    r, commit = repo
    diff = diff_of(r, {"src/pricing/rates.py": FIXED})
    with connect(fresh_db.app_dsn, autocommit=True) as c1:
        k1 = make_kernel("dead-worker")
        run_id = k1.submit(c1, TaskSpec(repo_url=str(r), base_commit=commit, issue="x",
                                        package_dirs=("src/pricing",), supplied_diffs=(b64(diff),)))
        drive_until(c1, k1, run_id, State.PATCH)
        c1.execute("UPDATE runs SET lease_until = now() - interval '1 second' WHERE run_id = %s", (run_id,))
    with connect(fresh_db.app_dsn, autocommit=True) as c2:
        k2 = make_kernel("new-worker")  # empty caches: the tree is re-fetched and checked against the journal
        drive_until(c2, k2, run_id, State.ORACLE)
        steps = c2.execute("SELECT step_key, attempt FROM steps WHERE run_id = %s ORDER BY step_key",
                           (run_id,)).fetchall()
        keys = [s["step_key"] for s in steps]
        assert keys == ["assemble/1", "baseline/tree", "intake", "intake/task", "patch/1"]
        assert all(s["attempt"] == 1 for s in steps)
        assert events.verify_chain(events.backlog(c2, None)).ok
