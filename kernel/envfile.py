"""Minimal ``.env`` loader shared by the CLI, probes and live tests.

* Tolerates a UTF-8 BOM (Windows editors write one; without this the first key would be ``\\ufeffKEY``).
* ``KEY=VALUE`` lines only; ``#`` comments, blank lines and an ``export`` prefix are accepted.
* Existing environment variables win. Values are never printed or returned, only the key names.
"""

from __future__ import annotations

import os
import re
from collections.abc import MutableMapping
from pathlib import Path

_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.removeprefix("﻿").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip().removeprefix("export ").strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        if not _KEY.fullmatch(k):
            raise ValueError(f"malformed .env key on line: {k[:40]!r}")
        out[k] = v
    return out


def load(path: Path, environ: MutableMapping[str, str] | None = None) -> list[str]:
    """Load ``path`` into ``environ`` (default ``os.environ``); return the key names newly set."""
    env = os.environ if environ is None else environ
    if not path.exists():
        return []
    loaded: list[str] = []
    for k, v in parse(path.read_text(encoding="utf-8-sig")).items():
        if k not in env:
            env[k] = v
            loaded.append(k)
    return sorted(loaded)
