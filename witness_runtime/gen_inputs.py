"""Witness input generation (blueprint §3.7.2 step 1). Runs in sandbox C, which never holds agent bytes.

Inputs are drawn by a dry ``@given`` body that only *records* what Hypothesis generates. The run seed
``S_run`` comes from the kernel CSPRNG and is recorded in the certificate.

Determinism (Dec 2 probe): Hypothesis has no ``settings(seed=...)`` parameter. The seed is applied with
the ``@seed(S)`` decorator, together with ``database=None`` (no example replay from disk) and
``phases=[Phase.generate]`` (no explicit, reuse or shrink phases). ``derandomize`` stays False: it
would pin every run to one hash-derived seed and defeat per-run rotation. The probe checks that the
same S gives a byte-identical batch across processes and that different S give different batches.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import seed as hseed
from hypothesis.strategies import SearchStrategy

from witness_runtime.evaluate import HoldoutInvalid, load_holdout
from witness_runtime.strictjson import dumps, encode_tagged

MAX_INPUTS = 1000


def generate(strategy: SearchStrategy[dict[str, Any]], seed_value: int, n: int) -> list[Any]:
    """Return up to ``n`` tagged-JSON kwargs dicts drawn from ``strategy`` under ``seed_value``.

    Fewer than ``n`` are returned only when Hypothesis exhausts a small input space. Duplicates are
    kept: they are part of the deterministic batch.
    """
    if not 1 <= n <= MAX_INPUTS:
        raise ValueError(f"n must be in 1..{MAX_INPUTS}")
    if not 0 <= seed_value < 2**64:
        raise ValueError("seed must be a 64-bit unsigned integer")
    collected: list[Any] = []

    @hseed(seed_value)
    @settings(
        max_examples=n,
        database=None,
        deadline=None,
        phases=[Phase.generate],
        derandomize=False,
        suppress_health_check=list(HealthCheck),
        report_multiple_bugs=False,
    )
    @given(strategy)
    def _dry(kwargs: dict[str, Any]) -> None:
        if len(collected) < n:
            collected.append(encode_tagged(kwargs))

    _dry()
    return collected


EXIT_INVALID_HOLDOUT = 2
EXIT_BAD_INPUT = 3


def main(argv: list[str]) -> int:
    """``python -m witness_runtime.gen_inputs <holdout.py> <seed> <n>`` prints the tagged inputs JSON.

    The holdout is re-checked by G1 and executed in the restricted namespace (evaluate.load_holdout); only its
    ``inputs`` strategy is used. The output is canonical JSON, so the same seed gives identical bytes in every
    process.
    """
    if len(argv) == 4 and argv[1] == "--await":
        return _await_main(argv)
    if len(argv) != 4:
        sys.stderr.write("usage: gen_inputs <holdout.py> <seed> <n>\n")
        return EXIT_BAD_INPUT
    try:
        ns = load_holdout(Path(argv[1]).read_bytes())
        batch = generate(ns["inputs"], int(argv[2]), int(argv[3]))
    except HoldoutInvalid as exc:
        sys.stdout.write(dumps({"error": "HOLDOUT_INVALID", "violations": exc.violations[:20]}).decode() + "\n")
        return EXIT_INVALID_HOLDOUT
    except Exception as exc:  # hypothesis errors (InvalidArgument, Unsatisfiable...) and NotEncodable
        sys.stdout.write(dumps({"error": "BAD_INPUTS", "detail": str(exc)[:200]}).decode() + "\n")
        return EXIT_BAD_INPUT
    if not batch or not all(isinstance(x, dict) for x in batch):
        detail = "inputs must be a non-empty batch of dicts"
        sys.stdout.write(dumps({"error": "BAD_INPUTS", "detail": detail}).decode() + "\n")
        return EXIT_BAD_INPUT
    sys.stdout.write(dumps(batch).decode() + "\n")
    return 0


def _await_main(argv: list[str]) -> int:
    """``--await <jobdir> <timeout_s>`` (warm witness): started by the warm pool when C is created, with
    Hypothesis already imported (module top). Waits for ``<jobdir>/ready`` (uploaded after ``holdout.py`` and
    ``args.json``), then behaves exactly like ``gen_inputs <jobdir>/holdout.py <seed> <n>``."""
    import json
    import time

    job, deadline = Path(argv[2]), time.monotonic() + float(argv[3])
    while not (job / "ready").exists():
        if time.monotonic() > deadline:
            return EXIT_BAD_INPUT
        time.sleep(0.01)
    args = json.loads((job / "args.json").read_text(encoding="utf-8"))
    return main([argv[0], str(job / "holdout.py"), str(int(args["seed"])), str(int(args["n"]))])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
