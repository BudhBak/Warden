"""Shared Docker-side helpers for the oracle tests: image, provider, and one cached demo baseline."""

from __future__ import annotations

import functools
import importlib.util
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

from kernel.phases.baseline_oracle import BaselineManifest, run_baseline
from kernel.sandboxes.base import ImageRef, Phase, Sandbox
from kernel.sandboxes.docker_local import DockerProvider
from tests.fixtures.repos import load_repo

ROOT = Path(__file__).resolve().parents[3]
PACKAGE_DIRS = ("src/pricing",)
RATES = "src/pricing/rates.py"
INIT = "src/pricing/__init__.py"

FIXED_RATES = b'''"""Price arithmetic in integer cents."""


def apply_discount(price_cents: int, percent: int) -> int:
    """Price after a percentage discount, rounded half up to the cent."""
    return (price_cents * (100 - percent) + 50) // 100


def tax_cents(price_cents: int, rate_bp: int) -> int:
    """Tax in cents for a rate in basis points, rounded half up."""
    return (price_cents * rate_bp + 5000) // 10000
'''


def build_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_oracle_image", ROOT / "scripts" / "build_oracle_image.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@functools.cache
def provider() -> DockerProvider:
    return DockerProvider()


@functools.cache
def image() -> ImageRef:
    """Build ``warden-oracle:m2`` when it is missing or stale, then pin to the id the daemon reports."""
    script = build_script()
    script.ensure_image()
    return ImageRef("oracle", script.TAG, provider().observed_digest(script.TAG))


def demo_trees() -> tuple[dict[str, bytes], dict[str, bytes]]:
    """``(visible tree, hidden F2P tests)`` of the demo ``pricing`` repository."""
    tree = load_repo("pricing")
    hidden = {k: tree.pop(k) for k in sorted(tree) if "hidden" in k}
    return tree, hidden


@functools.cache
def demo_baseline() -> BaselineManifest:
    tree, hidden = demo_trees()
    return run_baseline(provider(), image(), tree, PACKAGE_DIRS, hidden, reruns=3, timeout_s=120)


def with_files(tree: Mapping[str, bytes], files: Mapping[str, bytes]) -> dict[str, bytes]:
    """Copy of ``tree`` with ``files`` added or replaced."""
    out = dict(tree)
    out.update(files)
    return out


def patched(rates: bytes, tree: Mapping[str, bytes] | None = None) -> dict[str, bytes]:
    base = dict(demo_trees()[0] if tree is None else tree)
    base[RATES] = rates
    return base


class CountingProvider:
    """Wraps a provider and records every sandbox created (X3: one fresh sandbox per run)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.name = inner.name
        self.isolation = inner.isolation
        self.created: list[Phase] = []
        self.handles: list[str] = []

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> Sandbox:
        sb: Sandbox = self.inner.create(phase, image, timeout_s=timeout_s)
        self.created.append(phase)
        self.handles.append(sb.handle)
        return sb
