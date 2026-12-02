"""Warm fork-server mutant runner for SPECIFICITY (sandbox S, DETECT tier; blueprint §3.8).

Uploaded per job to ``/w/job/mutant_runner.py`` and run under the same ``env -i`` launcher environment as the
oracle. The parent imports pytest once; each mutant runs in a **forked child** that

1. copies the patched source tree ``/w/tree`` to a private ``/tmp/m/<id>`` and writes the mutated file there;
2. points ``oracle_fixtures.source_root`` at that copy (the oracle plugin puts it on ``sys.path`` at session
   start, after the sealed conftests are registered);
3. runs the sealed oracle suite with ``-x`` (first failure ends the run).

Exit code 1 (tests failed) or a timeout means the mutant was **killed**; 0 means it **survived**; anything else
(usage error, internal error, no tests) is an **error** and never counts either way. A kill is confirmed by
re-running the mutant in a fresh fork (blueprint: "kills are confirmed by one re-run in a fresh fork").

Agent code runs in these children, so a forger can fake every result: specificity is test-strength evidence for
honest patches, never a security check. The job file is ``/w/job/job.json``; one JSON line per mutant is
printed to stdout.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sys
import time
from typing import Any

JOB = "/w/job/job.json"
TREE = "/w/tree"
WORK = "/tmp/m"  # noqa: S108 -- inside the sandbox


def _child(mutant: dict[str, Any], args: list[str]) -> None:
    import oracle_fixtures
    import pytest

    root = os.path.join(WORK, str(mutant["id"]))
    shutil.copytree(TREE, root)
    target = os.path.join(root, mutant["path"])
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(mutant["source"])
    mutant_root = oracle_fixtures.source_root(root)
    oracle_fixtures.source_root = lambda tree_dir=TREE: mutant_root
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, 1)
    os.dup2(devnull, 2)
    code = pytest.main([*args, "--basetemp", os.path.join(root, ".bt")])
    os._exit(int(code))


def _run_once(mutant: dict[str, Any], args: list[str], timeout_s: float) -> tuple[str, int]:
    pid = os.fork()
    if pid == 0:
        try:
            _child(mutant, args)
        finally:
            os._exit(70)
    deadline = time.monotonic() + timeout_s
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            code = os.waitstatus_to_exitcode(status)
            if code == 1:
                return "killed", code
            if code == 0:
                return "survived", code
            return "error", code
        if time.monotonic() > deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            return "killed", -9  # a mutant that hangs the suite is detected (timeout counts as a kill)
        time.sleep(0.01)


def main() -> int:
    import oracle_fixtures  # noqa: F401  (warm imports: pytest and the oracle plugin load once, before forking)
    import pytest  # noqa: F401

    with open(JOB, encoding="utf-8") as fh:
        job = json.load(fh)
    args: list[str] = list(job["args"])
    timeout_s = float(job["timeout_s"])
    for mutant in job["mutants"]:
        t0 = time.monotonic()
        outcome, code = _run_once(mutant, args, timeout_s)
        confirmed = outcome != "killed"
        if outcome == "killed":
            again, _ = _run_once({**mutant, "id": f"{mutant['id']}r"}, args, timeout_s)
            confirmed = again == "killed"
            if not confirmed:
                outcome = "unconfirmed"
        ms = int((time.monotonic() - t0) * 1000)
        line = {"id": mutant["id"], "outcome": outcome, "code": code, "confirmed": confirmed, "ms": ms}
        sys.stdout.write(json.dumps(line) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
