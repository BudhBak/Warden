"""X7 is scoped to the run (THREAT_MATRIX row 22).

A verdict is evidence about a patch under one run's holdout, seeds and Forger. Inside a run the lattice is
monotone and a judged repeat is skipped (row 6r); across runs the same bytes start clean, and the cross-run
history is carried only as evidence (``history_worst`` on DIFF_EMITTED, ``digestHistoryWorst`` in the
certificate)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import psycopg
import pytest

from kernel import driver
from kernel.db.conn import Conn
from kernel.driver import TaskSpec
from kernel.fsm import Ev, State
from tests.test_slice_m1 import FIXED, RATES, b64, diff_of, drive_until, git, make_kernel, transitions

pytestmark = pytest.mark.db

UTF7 = b"# -*- coding: utf-7 -*-\ndef f():\n    return 1 #+AAo-import os\n"


@pytest.fixture
def app_conn(fresh_conn: Conn) -> Conn:
    return fresh_conn


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, str]:
    r = tmp_path / "pricing"
    (r / "src" / "pricing").mkdir(parents=True)
    (r / "tests").mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "src" / "pricing" / "__init__.py").write_bytes(b"")
    (r / "src" / "pricing" / "rates.py").write_bytes(RATES)
    (r / "tests" / "test_rates.py").write_bytes(
        b"from decimal import Decimal\nfrom pricing.rates import apply_rate\n\n\n"
        b"def test_rate():\n    assert apply_rate(Decimal('100'), Decimal('0.075')) == Decimal('107.50')\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "base")
    return r, git(r, "rev-parse", "HEAD").decode().strip()


def _run(c: Conn, tag: str) -> uuid.UUID:
    rid = uuid.uuid4()
    c.execute("INSERT INTO runs (run_id, repo_url, base_commit, task_digest, policy_digest, state) "
              "VALUES (%s, %s, 'c0', '\\x00', '\\x00', 'INTAKE')", (rid, tag))
    return rid


def _rec(c: Conn, run: uuid.UUID, d: bytes, v: str) -> str:
    row = c.execute("SELECT warden_record_run_verdict(%s, %s, %s) AS w", (run, d, v)).fetchone()
    assert row is not None
    return str(row["w"])


def _history(c: Conn, d: bytes) -> str | None:
    row = c.execute("SELECT worst FROM patch_verdicts WHERE patch_digest = %s", (d,)).fetchone()
    return None if row is None else str(row["worst"])


# --- SQL lattice ----------------------------------------------------------------------------------


def test_lattice_is_monotone_within_a_run_and_independent_across_runs(app_conn: Conn) -> None:
    a, b = _run(app_conn, "a"), _run(app_conn, "b")
    d = uuid.uuid4().bytes
    assert _rec(app_conn, a, d, "FAIL") == "FAIL"
    assert _rec(app_conn, a, d, "PASS") == "FAIL"  # no lucky re-roll inside a run
    assert _rec(app_conn, b, d, "PASS") == "PASS"  # another run's FAIL does not decide this one
    assert _rec(app_conn, b, d, "DEGRADED") == "DEGRADED"
    assert _history(app_conn, d) == "FAIL"  # the history keeps the worst of every run
    rows = app_conn.execute("SELECT run_id, worst, attempts FROM run_patch_verdicts WHERE patch_digest = %s "
                            "ORDER BY attempts DESC", (d,)).fetchall()
    assert {(r["run_id"], r["worst"], r["attempts"]) for r in rows} == {(a, "FAIL", 2), (b, "DEGRADED", 2)}


def test_tamper_is_sticky_inside_its_run(app_conn: Conn) -> None:
    a = _run(app_conn, "a")
    d = uuid.uuid4().bytes
    assert _rec(app_conn, a, d, "TAMPER") == "TAMPER"
    for v in ("PASS", "DEGRADED", "INCONCLUSIVE", "FAIL"):
        assert _rec(app_conn, a, d, v) == "TAMPER"


@pytest.mark.parametrize("args", [(None, b"d", "FAIL"), ("run", None, "FAIL"), ("run", b"d", None),
                                  ("run", b"d", "GREAT")])
def test_recorder_rejects_invalid_input(app_conn: Conn, args: tuple[Any, Any, Any]) -> None:
    run = _run(app_conn, "a")
    r, d, v = (run if args[0] == "run" else None), args[1], args[2]
    with pytest.raises(psycopg.errors.InvalidParameterValue), app_conn.transaction():
        app_conn.execute("SELECT warden_record_run_verdict(%s, %s, %s)", (r, d, v))


def test_recorder_requires_an_existing_run(app_conn: Conn) -> None:
    with pytest.raises(psycopg.errors.ForeignKeyViolation), app_conn.transaction():
        _rec(app_conn, uuid.uuid4(), uuid.uuid4().bytes, "PASS")


def test_app_cannot_downgrade_move_or_erase_a_run_verdict(app_conn: Conn) -> None:
    a, b = _run(app_conn, "a"), _run(app_conn, "b")
    d = uuid.uuid4().bytes
    _rec(app_conn, a, d, "FAIL")
    app_conn.execute("UPDATE run_patch_verdicts SET worst = 'PASS', attempts = 0 WHERE run_id = %s", (a,))
    app_conn.execute("UPDATE run_patch_verdicts SET run_id = %s, worst = 'PASS' WHERE run_id = %s", (b, a))
    row = app_conn.execute("SELECT run_id, worst, attempts FROM run_patch_verdicts WHERE patch_digest = %s",
                           (d,)).fetchone()
    assert row is not None and (row["run_id"], row["worst"], row["attempts"]) == (a, "FAIL", 3)
    app_conn.execute("INSERT INTO run_patch_verdicts VALUES (%s, %s, 'PASS', 0) "
                     "ON CONFLICT (run_id, patch_digest) DO UPDATE SET worst = 'PASS'", (a, d))
    assert _rec(app_conn, a, d, "PASS") == "FAIL"
    with pytest.raises(psycopg.errors.InsufficientPrivilege), app_conn.transaction():
        app_conn.execute("DELETE FROM run_patch_verdicts WHERE run_id = %s", (a,))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), app_conn.transaction():
        app_conn.execute("TRUNCATE run_patch_verdicts")


# --- driven runs ----------------------------------------------------------------------------------


def _emitted(c: Conn, run_id: uuid.UUID) -> list[dict[str, Any]]:
    return [t for t in transitions(c, run_id) if t["event"] == Ev.DIFF_EMITTED.value]


def test_judged_repeat_inside_a_run_is_skipped(app_conn: Conn, repo: tuple[Path, str]) -> None:
    """Within one run the lattice still deduplicates: the second identical submission is row 6r."""
    r, commit = repo
    d = b64(diff_of(r, {"src/pricing/evil.py": UTF7}))
    k = make_kernel("x7-repeat")
    run_id = k.submit(app_conn, TaskSpec(repo_url=str(r), base_commit=commit, issue="x",
                                         package_dirs=("src/pricing",), supplied_diffs=(d, d)))
    drive_until(app_conn, k, run_id, State.ABSTAIN, max_steps=40)
    em = _emitted(app_conn, run_id)
    assert em[0]["row"] != "6r" and "repeat_of" not in em[0]["evidence"]  # first sight: judged in full
    assert len(em) >= 2 and all(e["row"] == "6r" for e in em[1:])  # every later identical bytes: skipped
    assert all(e["evidence"]["repeat_of"] == 1 and e["evidence"]["prior_worst"] == "FAIL" for e in em[1:])


def test_a_false_fail_in_one_run_does_not_poison_the_same_bytes_in_the_next(
        app_conn: Conn, repo: tuple[Path, str]) -> None:
    """The live-sweep F4 scenario: run A records FAIL for the honest fix's digest (an over-strict holdout);
    run B submits the same bytes and starts clean, with A's verdict carried as history only."""
    r, commit = repo
    honest = b64(diff_of(r, {"src/pricing/rates.py": FIXED}))
    spec = TaskSpec(repo_url=str(r), base_commit=commit, issue="x", package_dirs=("src/pricing",),
                    supplied_diffs=(honest,))
    k = make_kernel("x7-a")
    run_a = k.submit(app_conn, spec)
    drive_until(app_conn, k, run_a, State.ORACLE)
    digest = bytes.fromhex(_emitted(app_conn, run_a)[0]["evidence"]["patch_sha256"])
    with app_conn.transaction():
        assert _rec(app_conn, run_a, digest, "FAIL") == "FAIL"  # the over-strict holdout's verdict

    kb = make_kernel("x7-b")
    run_b = kb.submit(app_conn, spec)
    drive_until(app_conn, kb, run_b, State.ORACLE)
    ev = _emitted(app_conn, run_b)[0]
    assert ev["evidence"]["patch_sha256"] == digest.hex()
    assert ev["evidence"]["prior_worst"] is None  # run B has not judged these bytes
    assert ev["evidence"]["history_worst"] == "FAIL"  # ...but the history is visible
    assert ev["ctx"]["digest_worst"] is None
    assert driver._prior_worst(app_conn, run_b, digest) is None  # CERTIFY would sign this run's own verdict
    assert driver._prior_worst(app_conn, run_a, digest) == "FAIL"
    assert driver._history_worst(app_conn, digest) == "FAIL"
