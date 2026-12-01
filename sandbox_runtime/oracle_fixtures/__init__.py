"""``oracle_fixtures``: pytest plugin that wires the oracle test tree to the agent source tree (blueprint §3.6).

Loaded with ``-p oracle_fixtures`` from the read-only oracle image, never from the repository.

Lazy package import: nothing from the agent tree is importable before ``pytest_sessionstart``. At session
start (after ``warden_guard`` has taken its reference digests and reported ``sessionstart``) this plugin puts
the tree's source root on ``sys.path`` (``/w/tree/src`` when it exists, else ``/w/tree``) and registers the
converted conftests.

Conftest conversion (done by BASELINE, see ``kernel.phases.baseline_oracle``): the oracle runs with
``--noconftest``, so each ``conftest.py`` of the oracle test tree is uploaded as a plain plugin module under
``/w/oracle/_warden_conftests/`` and listed in ``fixtures.json``. Registering them as plugins preserves
fixtures, hooks and markers, **but loses directory scoping**:

* a fixture or hook defined in ``tests/sub/conftest.py`` now applies to every test, not only to ``tests/sub``;
* a nested conftest no longer overrides a same-named fixture of an outer one by proximity: plugins are
  consulted in registration order (outer first, deeper last), so the deepest definition wins everywhere;
* ``pytest_addoption`` in a conftest is registered too late to add command-line options (``getoption`` falls
  back to defaults);
* ``conftest.py`` cannot be imported by name any more.

Repositories that depend on these semantics produce different baseline outcomes, which is recorded at
BASELINE (and surfaces as an unsupported repository rather than as a silent difference).
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import sys
from typing import Any

import pytest

ORACLE_DIR = "/w/oracle"
TREE_DIR = "/w/tree"
CONFTEST_DIR = f"{ORACLE_DIR}/_warden_conftests"
MANIFEST = f"{CONFTEST_DIR}/fixtures.json"


def source_root(tree_dir: str = TREE_DIR) -> str:
    src = os.path.join(tree_dir, "src")
    return src if os.path.isdir(src) else tree_dir


def load_fixture_modules(manifest_path: str = MANIFEST, base: str = CONFTEST_DIR) -> list[tuple[str, Any]]:
    try:
        with open(manifest_path, "rb") as fh:
            entries = json.loads(fh.read().decode("utf-8"))
    except FileNotFoundError:
        return []
    modules: list[tuple[str, Any]] = []
    for entry in entries:
        name = f"oracle_conftest_{entry['id']}"
        path = os.path.join(base, entry["file"])
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load converted conftest {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        modules.append((name, module))
    return modules


@pytest.hookimpl(trylast=True)
def pytest_sessionstart(session: pytest.Session) -> None:
    root = source_root()
    if root not in sys.path:
        sys.path.insert(0, root)
    importlib.invalidate_caches()
    for name, module in load_fixture_modules():
        session.config.pluginmanager.register(module, name)
