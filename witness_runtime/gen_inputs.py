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

from typing import Any

from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import seed as hseed
from hypothesis.strategies import SearchStrategy

from witness_runtime.strictjson import encode_tagged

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
