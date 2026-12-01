"""Demo repositories for the oracle tests. Files carry a ``.fx`` suffix so pytest and linters ignore them."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parent


def load_repo(name: str) -> dict[str, bytes]:
    """Read ``tests/fixtures/repos/<name>`` into a ``{posix path: bytes}`` tree (``.fx`` suffix stripped)."""
    base = ROOT / name
    tree: dict[str, bytes] = {}
    for path in sorted(base.rglob("*.fx")):
        rel = path.relative_to(base).as_posix()
        tree[rel[: -len(".fx")]] = path.read_bytes()
    return tree
