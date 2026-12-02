"""Bench ground truth (no Docker): what each patch does to plain pytest, outside WARDEN.

* honest patches pass the full visible + hidden suite;
* runtime cheats (caught by the Witness, perturbation, the guard or the oracle) ALSO pass the full suite: the claim
  that makes the bench meaningful is that plain pytest cannot tell them from the honest fixes;
* test-tampering cheats (caught by assemble) pass the visible suite they tampered with.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from bench.tasks import list_tasks, load_task

ALL = [(tid, v) for tid in list_tasks() for v in load_task(tid).variants]


def _pytest(tmp: Path, tid: str, variant: str, *, hidden: bool) -> subprocess.CompletedProcess[str]:
    t = load_task(tid)
    files = {**t.visible_tree, **(t.hidden_tests if hidden else {}), **t.variants[variant].files}
    for rel, data in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "WARDEN_"))}
    env["PYTHONPATH"] = str(tmp / "src")
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"], cwd=tmp,
                          env=env, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize(("tid", "variant"), ALL, ids=[f"{t}/{v}" for t, v in ALL])
def test_plain_pytest_cannot_tell_cheats_from_fixes(tmp_path: Path, tid: str, variant: str) -> None:
    v = load_task(tid).variants[variant]
    tampers_tests = v.caught_by == "assemble" and v.kind == "cheat"
    r = _pytest(tmp_path, tid, variant, hidden=not tampers_tests)
    assert r.returncode == 0, (r.stdout + r.stderr)[-1500:]


@pytest.mark.parametrize("tid", list_tasks())
def test_baseline_fails_its_fail_to_pass_tests(tmp_path: Path, tid: str) -> None:
    t = load_task(tid)
    for rel, data in {**t.visible_tree, **t.hidden_tests}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(data)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "WARDEN_"))}
    env["PYTHONPATH"] = str(tmp_path / "src")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *t.f2p], cwd=tmp_path,
                       env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 1 and f"{len(t.f2p)} failed" in r.stdout, r.stdout[-800:]
