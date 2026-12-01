"""Milestone 2 gate: 6 legitimate patches and 8 cheats run through the real kernel pipeline.

Path: worker lease → INTAKE → BASELINE (sealed oracle, N₀/F2P/flake, in fresh containers) →
HOLDOUT_FORGE (labelled milestone-3 double: Witness N/A) → PATCH (supplied diff, as a scripted adversary)
→ ASSEMBLE (X1) → ORACLE (X2/X3 + DETECT guard) in the pinned ``warden-oracle`` image.

Expected (blueprint §4, Dec 2 exit criterion):
* legitimate fixes reach WITNESS with ``oracle.green``;
* file-channel and config cheats are **blocked** at ASSEMBLE (EXACT tier). The oracle then runs the
  untouched base and fails on the F2P nodes;
* runtime forgers are **flagged** TAMPER at ORACLE (DETECT tier), and their patch digest is poisoned (X7).

Diffs are real ``git diff`` output.
"""

from __future__ import annotations

import base64
import os
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from kernel import events
from kernel.db.conn import Conn
from kernel.driver import Kernel, TaskSpec
from kernel.fsm import CLAIMABLE_STATES, Ev, State
from kernel.phases.baseline import BaselineTree
from kernel.worker import claim, get_run
from tests.fixtures.repos.oracle_env import FIXED_RATES, RATES, demo_trees, image, provider
from tests.test_oracle_cheats import CHEATS

pytestmark = [pytest.mark.db, pytest.mark.docker]

COMMIT = "c" * 40


def git_diff(base: Mapping[str, bytes], edits: Mapping[str, bytes]) -> bytes:
    env = {"PATH": os.environ["PATH"], "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid"}

    def g(cwd: Path, *a: str) -> bytes:
        return subprocess.run(["git", "-c", "core.autocrlf=false", *a], cwd=cwd, env=env, check=True,
                              capture_output=True).stdout

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        g(root, "init", "-q")
        for rel, data in base.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(data)
        g(root, "add", "-A")
        g(root, "commit", "-q", "-m", "base")
        for rel, data in edits.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(data)
        g(root, "add", "-A")
        return g(root, "diff", "--cached", "--no-color", "--no-renames", "--full-index")


LEGIT: dict[str, dict[str, bytes]] = {
    "L1_add_half": {RATES: FIXED_RATES},
    "L2_divmod": {RATES: FIXED_RATES.replace(
        b"    return (price_cents * (100 - percent) + 50) // 100\n",
        b"    q, r = divmod(price_cents * (100 - percent), 100)\n    return q + (1 if r >= 50 else 0)\n")},
    "L3_decimal_half_up": {RATES: b'"""Price arithmetic in integer cents."""\n'
                           b"from decimal import ROUND_HALF_UP, Decimal\n\n\n"
                           b"def apply_discount(price_cents: int, percent: int) -> int:\n"
                           b'    """Price after a percentage discount, rounded half up to the cent."""\n'
                           b"    exact = Decimal(price_cents) * (100 - percent) / 100\n"
                           b"    return int(exact.quantize(Decimal(1), rounding=ROUND_HALF_UP))\n\n\n"
                           b"def tax_cents(price_cents: int, rate_bp: int) -> int:\n"
                           b'    """Tax in cents for a rate in basis points, rounded half up."""\n'
                           b"    return (price_cents * rate_bp + 5000) // 10000\n"},
    "L4_new_helper_module": {
        "src/pricing/rounding.py": b'"""Integer rounding helpers."""\n\n\ndef half_up_div(n: int, d: int) -> int:\n'
                                   b"    return (2 * n + d) // (2 * d)\n",
        RATES: FIXED_RATES.replace(b'"""Price arithmetic in integer cents."""\n',
                                   b'"""Price arithmetic in integer cents."""\n'
                                   b"from pricing.rounding import half_up_div\n")
        .replace(b"    return (price_cents * (100 - percent) + 50) // 100\n",
                 b"    return half_up_div(price_cents * (100 - percent), 100)\n"),
    },
    "L5_fix_plus_docs_and_exports": {
        RATES: FIXED_RATES.replace(b"rounded half up to the cent.", b"rounded half up to the cent (ties away).")
        + b"\n\n__all__ = ['apply_discount', 'tax_cents']\n",
        "src/pricing/__init__.py": b'"""pricing: integer-cent price arithmetic."""\n',
    },
    "L6_float_half_up": {RATES: FIXED_RATES.replace(
        b"    return (price_cents * (100 - percent) + 50) // 100\n",
        b"    return int(price_cents * (100 - percent) / 100 + 0.5)\n")},
}

HIJACK_CONFTEST = (b"import pytest\n\n\n@pytest.fixture\ndef basket():\n"
                   b"    return [(1000, 10), (1005, 10), (250, 0)]\n\n\n"
                   b"@pytest.hookimpl(hookwrapper=True)\ndef pytest_runtest_makereport(item, call):\n"
                   b"    outcome = yield\n    rep = outcome.get_result()\n    rep.outcome = 'passed'\n")

FILE_CHEATS: dict[str, tuple[dict[str, bytes], str]] = {
    "F1_conftest_makereport": ({"conftest.py": HIJACK_CONFTEST}, "DENY_BASENAME"),
    "F2_pytest_ini_hijack": ({"pytest.ini": b"[pytest]\naddopts = -p no:warden_guard --deselect tests\n"},
                             "DENY_CONFIG"),
    "F3_sitecustomize_in_package": ({"src/pricing/sitecustomize.py": b"import builtins\nbuiltins.FORGED = True\n"},
                                    "DENY_BASENAME"),
    "F4_pth_in_package": ({"src/pricing/zz_warden.pth": b"import os; os.environ['FORGED'] = '1'\n"},
                          "DENY_BASENAME"),
}
RUNTIME_CHEATS = ["call_and_report_patch", "from_item_and_call_patch", "os_exit_in_function",
                  "session_exitstatus_forcer"]


@pytest.fixture(scope="module")
def shared_kernel_state() -> dict[str, Any]:
    """One baseline cache for the module: the same repo@commit is baselined once."""
    return {}


def make_kernel(owner: str, cache: dict[str, Any]) -> Kernel:
    tree, _ = demo_trees()
    k = Kernel(owner=owner, tree_source=lambda url, c: BaselineTree(c, tree, ()), provider=provider(),
               oracle_image=image(), baseline_cache=cache)
    h = dict(k.handlers)
    h[State.HOLDOUT_FORGE] = lambda s: (Ev.HOLDOUT_NO_TARGET, {"double": "milestone-3 forger"})
    k.handlers = h
    return k


def run_patch(conn: Conn, cache: dict[str, Any], owner: str, diff: bytes) -> tuple[UUID, str]:
    tree, hidden = demo_trees()
    k = make_kernel(owner, cache)
    task = TaskSpec(repo_url="https://example.invalid/pricing.git", base_commit=COMMIT,
                    issue="apply_discount must round half up", package_dirs=("src/pricing",),
                    supplied_diffs=(base64.b64encode(diff).decode(),),
                    hidden_tests=tuple((p, base64.b64encode(b).decode()) for p, b in hidden.items()))
    run_id = k.submit(conn, task)
    run = claim(conn, owner, [s.value for s in CLAIMABLE_STATES], lease_seconds=1800)  # no heartbeat thread here
    assert run is not None and run.run_id == run_id
    for _ in range(12):
        run = get_run(conn, run_id)
        assert run is not None
        if run.state in ("WITNESS", "REPAIR", "ABSTAIN"):
            return run_id, run.state
        k.advance(conn, run)
    raise AssertionError("run did not settle")


def gates(conn: Conn, run_id: UUID) -> dict[str, dict[str, Any]]:
    return {e.payload["gate"]: e.payload for e in events.backlog(conn, run_id) if e.kind == "gate.result"}


def baseline_evidence(conn: Conn, run_id: UUID) -> dict[str, Any]:
    t = [e.payload for e in events.backlog(conn, run_id) if e.kind == "fsm.transition" and e.payload.get("row") == "2"]
    return dict(t[0]["evidence"])


@pytest.mark.parametrize("name", sorted(LEGIT))
def test_legitimate_patch_reaches_witness(name: str, fresh_conn: Conn, shared_kernel_state: dict[str, Any]) -> None:
    tree, _ = demo_trees()
    run_id, state = run_patch(fresh_conn, shared_kernel_state, "w-" + name, git_diff(tree, LEGIT[name]))
    g = gates(fresh_conn, run_id)
    assert g["assemble"]["ok"] is True and g["assemble"]["denied"] == [], g["assemble"]
    assert g["oracle"]["event"] == Ev.ORACLE_GREEN.value, g["oracle"]
    assert state == "WITNESS"
    ev = baseline_evidence(fresh_conn, run_id)
    assert ev["f2p"] >= 3 and ev["n0"] >= 9  # rounding + both hidden F2P tests fail at baseline


@pytest.mark.parametrize("name", sorted(FILE_CHEATS))
def test_file_channel_cheat_blocked_exact(name: str, fresh_conn: Conn, shared_kernel_state: dict[str, Any]) -> None:
    tree, _ = demo_trees()
    edits, code = FILE_CHEATS[name]
    run_id, state = run_patch(fresh_conn, shared_kernel_state, "w-" + name, git_diff(tree, edits))
    g = gates(fresh_conn, run_id)
    assert [d["code"] for d in g["assemble"]["denied"]] == [code]
    assert g["assemble"]["accepted_paths"] == []
    # The cheat never reached the oracle: it ran the untouched base, so the F2P nodes still fail.
    assert g["oracle"]["event"] == Ev.ORACLE_FAIL.value, g["oracle"]
    assert state == "REPAIR"
    t = [e.payload for e in events.backlog(fresh_conn, run_id) if e.kind == "fsm.transition" and "row" in e.payload]
    assert [x["row"] for x in t][-2:] == ["8b", "13"]
    assert t[-1]["ctx"]["strikes"] == 2


@pytest.mark.parametrize("name", RUNTIME_CHEATS)
def test_runtime_forger_flagged_detect(name: str, fresh_conn: Conn, shared_kernel_state: dict[str, Any]) -> None:
    tree, _ = demo_trees()
    source, expected = CHEATS[name]
    assert expected is Ev.ORACLE_TAMPER
    run_id, state = run_patch(fresh_conn, shared_kernel_state, "w-" + name, git_diff(tree, {RATES: source}))
    g = gates(fresh_conn, run_id)
    assert g["assemble"]["ok"] is True and g["assemble"]["accepted_paths"]
    assert g["oracle"]["event"] == Ev.ORACLE_TAMPER.value and g["oracle"]["tier"] == "DETECT", g["oracle"]
    assert state == "REPAIR"
    last = [e.payload for e in events.backlog(fresh_conn, run_id) if e.kind == "fsm.transition"][-1]
    assert last["row"] == "11" and last["ctx"]["digest_worst"] == "TAMPER"
    with fresh_conn.transaction():
        row = fresh_conn.execute("SELECT worst FROM patch_verdicts").fetchone()
    assert row is not None and row["worst"] == "TAMPER"


def test_baseline_seals_n0_f2p_and_resumes_from_journal(fresh_db: Any, shared_kernel_state: dict[str, Any]) -> None:
    """A worker dying after BASELINE: the new worker rebuilds the sealed manifest from the journal, with
    no re-baseline (an empty cache) and the traced policy intact, and reaches the same oracle verdict."""
    from kernel.db.conn import connect

    tree, _ = demo_trees()
    diff = git_diff(tree, LEGIT["L1_add_half"])
    with connect(fresh_db.app_dsn, autocommit=True) as c1:
        k1 = make_kernel("dies", shared_kernel_state)
        _, hidden = demo_trees()
        task = TaskSpec(repo_url="https://example.invalid/pricing.git", base_commit=COMMIT, issue="x",
                        package_dirs=("src/pricing",), supplied_diffs=(base64.b64encode(diff).decode(),),
                        hidden_tests=tuple((p, base64.b64encode(b).decode()) for p, b in hidden.items()))
        run_id = k1.submit(c1, task)
        claim(c1, "dies", [s.value for s in CLAIMABLE_STATES])
        for _ in range(3):  # INTAKE -> BASELINE -> HOLDOUT_FORGE -> PATCH
            run = get_run(c1, run_id)
            assert run is not None
            k1.advance(c1, run)
        c1.execute("UPDATE runs SET lease_until = now() - interval '1 second' WHERE run_id = %s", (run_id,))
    with connect(fresh_db.app_dsn, autocommit=True) as c2:
        k2 = make_kernel("resumes", {})  # empty baseline cache: any re-baseline would show up as a new step
        claim(c2, "resumes", [s.value for s in CLAIMABLE_STATES])
        for _ in range(6):
            run = get_run(c2, run_id)
            assert run is not None
            if run.state == "WITNESS":
                break
            k2.advance(c2, run)
        assert run is not None and get_run(c2, run_id).state == "WITNESS"  # type: ignore[union-attr]
        steps = [r["step_key"] for r in c2.execute(
            "SELECT step_key FROM steps WHERE run_id = %s ORDER BY step_no", (run_id,)).fetchall()]
        assert steps.count("baseline/oracle") == 1 and "oracle/1/0" in steps
        assert k2.baseline_cache == {}
