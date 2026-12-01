"""Shared helpers for the holdout and witness tests: the witness image, the demo target and the authored holdout."""

from __future__ import annotations

import functools
from pathlib import Path

from kernel.phases.holdout import Holdout, TargetSig, witness_targets
from kernel.phases.lift import LiftedCase, lift
from kernel.sandboxes.base import ImageRef
from tests.fixtures.repos.oracle_env import PACKAGE_DIRS, demo_trees, provider

HERE = Path(__file__).parent
AUTHORED_PATH = HERE / "pricing_apply_discount.py"
T = "tests/test_rates.py::"
H = "tests/test_rates_hidden.py::"
F2P = frozenset({T + "test_rounds_half_up", T + "test_basket_total", H + "test_hidden_half_up_small",
                 H + "test_hidden_half_up_large"})
P2P_LIFTABLE = frozenset({T + "test_no_discount", T + "test_exact_discount"})


@functools.cache
def witness_image() -> ImageRef:
    """Build ``warden-witness:m3`` when missing or stale, then pin to the id the daemon reports."""
    import importlib.util

    path = HERE.parents[2] / "scripts" / "build_witness_image.py"
    spec = importlib.util.spec_from_file_location("build_witness_image", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ensure_image()
    return ImageRef("witness", mod.TAG, provider().observed_digest(mod.TAG))


def baseline_tree() -> dict[str, bytes]:
    """The demo repository without the hidden tests."""
    return demo_trees()[0]


def full_tree() -> dict[str, bytes]:
    visible, hidden = demo_trees()
    return {**visible, **hidden}


def demo_target() -> TargetSig:
    targets = witness_targets(full_tree(), F2P, PACKAGE_DIRS)
    assert [t.target for t in targets] == ["pricing.rates:apply_discount"]
    return targets[0]


def authored_holdout() -> Holdout:
    return Holdout(demo_target(), AUTHORED_PATH.read_bytes(), "authored", "authored")


def f2p_lifted() -> list[LiftedCase]:
    """Literal asserts of the fail-to-pass tests (the hidden tests plus ``test_rounds_half_up``)."""
    t = demo_target()
    return list(lift(full_tree(), F2P, "apply_discount", t.params).cases)


def regression_cases() -> list[LiftedCase]:
    """Cases lifted from passing baseline tests: (input, expected) pairs that hold on the baseline."""
    t = demo_target()
    return list(lift(full_tree(), P2P_LIFTABLE, "apply_discount", t.params).cases)


