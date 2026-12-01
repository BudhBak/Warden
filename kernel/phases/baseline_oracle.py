"""BASELINE, part 2 (sandbox B0): collect N0, measure flakiness, convert conftests, trace test support (§3.3 row 2).

Everything here that touches pytest runs through the same launcher as the ORACLE phase (``kernel.phases.oracle``)
in a fresh sandbox per run (X3), on the *baseline* tree. The result is a sealed :class:`BaselineManifest`: only
integers and strings, canonicalised with JCS, so its digest can be signed.
"""

from __future__ import annotations

import ast
import hashlib
import json
import posixpath
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from kernel.assemble.policy import trace_test_support
from kernel.cert import jcs
from kernel.phases.oracle import (
    DEFAULT_TIMEOUT_S,
    SessionResult,
    audit_key,
    fold_phases,
    run_session,
)
from kernel.sandboxes.base import ImageRef, Phase, SandboxError, SandboxProvider

CONFTEST_DIR = "_warden_conftests"
FIXTURES_MANIFEST = f"{CONFTEST_DIR}/fixtures.json"
PINNED_INI = "pinned.ini"
GUARD_REF = "guard_ref.json"
_TEST_DIR_NAMES = frozenset({"tests", "test"})

PINNED_INI_TEXT = b"""[pytest]
python_files = test_*.py *_test.py
python_classes = Test*
python_functions = test_*
norecursedirs = _warden_conftests .git
testpaths = .
addopts =
xfail_strict = false
"""


class BaselineUnsupported(Exception):
    """Collection fails at baseline, no tests were collected, or the suite cannot be run (-> FSM row 3)."""


@dataclass(frozen=True)
class BaselineManifest:
    n0: frozenset[str]
    outcomes: Mapping[str, str]  # baseline outcome per node (majority over reruns)
    flaky: frozenset[str]
    flake_rate_ppm: int  # integers only: signed objects carry no floats
    f2p: frozenset[str]  # consistently failing at baseline
    p2p: frozenset[str]  # consistently passing at baseline
    traced_test_support: frozenset[str]  # repo paths of the test-support modules the oracle tests import
    plugin_allowlist: tuple[str, ...]
    guard_ref: Mapping[str, str]
    oracle_files: Mapping[str, bytes]  # uploaded to /w/oracle
    package_dirs: tuple[str, ...] = ()
    audit_allow: tuple[str, ...] = field(default_factory=tuple)  # audit hits the clean baseline already shows

    def to_json(self) -> dict[str, Any]:
        return {
            "version": 1,
            "n0": sorted(self.n0),
            "outcomes": {k: self.outcomes[k] for k in sorted(self.outcomes)},
            "flaky": sorted(self.flaky),
            "flake_rate_ppm": int(self.flake_rate_ppm),
            "f2p": sorted(self.f2p),
            "p2p": sorted(self.p2p),
            "traced_test_support": sorted(self.traced_test_support),
            "plugin_allowlist": list(self.plugin_allowlist),
            "guard_ref": {k: self.guard_ref[k] for k in sorted(self.guard_ref)},
            "oracle_files": {k: hashlib.sha256(self.oracle_files[k]).hexdigest() for k in sorted(self.oracle_files)},
            "package_dirs": list(self.package_dirs),
            "audit_allow": sorted(self.audit_allow),
        }

    def digest(self) -> bytes:
        return jcs.digest(self.to_json())


# --- tree splitting -------------------------------------------------------------------------------
def _in_package_dir(path: str, package_dirs: tuple[str, ...]) -> bool:
    return any(path == d or path.startswith(d.rstrip("/") + "/") for d in package_dirs)


def is_oracle_path(path: str, package_dirs: tuple[str, ...] = ()) -> bool:
    """Oracle file: lives in a ``tests``/``test`` directory, is a conftest, or is named like a test module.

    Files inside a declared package directory are agent source even when they are named like tests, unless they
    sit in a ``tests`` directory, so a package module called ``test_utils.py`` is not lifted out of the tree.
    """
    segs = path.split("/")
    base = segs[-1]
    if any(s in _TEST_DIR_NAMES for s in segs[:-1]):
        return True
    if _in_package_dir(path, package_dirs):
        return False
    return base == "conftest.py" or base.endswith("_test.py") or (base.startswith("test_") and base.endswith(".py"))


def split_tree(
    tree: Mapping[str, bytes], package_dirs: tuple[str, ...]
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """``(oracle test files incl. conftests, source tree)``; every path lands in exactly one of them."""
    oracle: dict[str, bytes] = {}
    source: dict[str, bytes] = {}
    for path, data in tree.items():
        (oracle if is_oracle_path(path, package_dirs) else source)[path] = data
    return oracle, source


# --- oracle file layout ---------------------------------------------------------------------------
def _conftest_order(paths: Iterable[str]) -> list[str]:
    return sorted(paths, key=lambda p: (p.count("/"), p))


def build_oracle_files(
    tests: Mapping[str, bytes], guard_ref: Mapping[str, str] | None = None
) -> dict[str, bytes]:
    """Lay out ``/w/oracle``: test files in place, conftests converted to plugin modules, ini and reference."""
    files: dict[str, bytes] = {}
    conftests = [p for p in tests if posixpath.basename(p) == "conftest.py"]
    for path, data in tests.items():
        if path not in conftests:
            files[path] = data
    entries = []
    for i, path in enumerate(_conftest_order(conftests)):
        name = f"c{i:03d}.py"
        files[f"{CONFTEST_DIR}/{name}"] = tests[path]
        entries.append({"id": f"{i:03d}", "file": name, "origin": path})
    files[FIXTURES_MANIFEST] = json.dumps(entries, sort_keys=True, indent=1).encode("utf-8")
    files[PINNED_INI] = PINNED_INI_TEXT
    if guard_ref is not None:
        doc = {"digests": {k: guard_ref[k] for k in sorted(guard_ref)}}
        files[GUARD_REF] = json.dumps(doc, sort_keys=True, indent=1).encode("utf-8")
    return files


# --- test-support trace ---------------------------------------------------------------------------
def _module_of(path: str) -> str | None:
    if not path.endswith(".py"):
        return None
    segs = path[: -len(".py")].split("/")
    if segs and segs[0] == "src" and len(segs) > 1:
        segs = segs[1:]
    if segs[-1] == "__init__":
        segs = segs[:-1]
    return ".".join(segs) if segs else None


def imports_of(path: str, source: bytes) -> set[str]:
    """Dotted module names a file imports (relative imports resolved against the file's own location)."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return set()
    here = _module_of(path) or ""
    pkg_parts = here.split(".") if here else []
    if posixpath.basename(path) != "__init__.py" and pkg_parts:
        pkg_parts = pkg_parts[:-1]
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                keep = len(pkg_parts) - (node.level - 1)
                if keep < 0:
                    continue
                base = ".".join([*pkg_parts[:keep], *([node.module] if node.module else [])])
            else:
                base = node.module or ""
            if not base:
                continue
            found.add(base)
            for alias in node.names:
                found.add(f"{base}.{alias.name}")
    return found


def trace_imports(tree: Mapping[str, bytes], oracle_paths: Iterable[str]) -> frozenset[str]:
    """Repo paths of test-support modules reachable (transitively) from the oracle test files."""
    module_to_path: dict[str, str] = {}
    for path in sorted(tree):
        mod = _module_of(path)
        if mod is not None:
            module_to_path.setdefault(mod, path)
            if path.startswith("src/"):
                module_to_path.setdefault(".".join(path[: -len(".py")].split("/")), path)
    seen: set[str] = set()
    queue = [(p, tree[p]) for p in sorted(oracle_paths) if p in tree and p.endswith(".py")]
    while queue:
        path, data = queue.pop()
        for mod in imports_of(path, data):
            if mod in seen:
                continue
            seen.add(mod)
            target = module_to_path.get(mod)
            if target is not None and target in tree:
                queue.append((target, tree[target]))
    return trace_test_support(seen, module_to_path)


# --- baseline runs --------------------------------------------------------------------------------
def _per_node_outcomes(records: list[dict[str, Any]], nonce: str, nodes: frozenset[str]) -> dict[str, str]:
    phases: dict[str, dict[str, str]] = {}
    for rec in records:
        if rec.get("nonce") == nonce and rec.get("kind") == "report":
            phases.setdefault(str(rec["nodeid"]), {})[str(rec["when"])] = str(rec["outcome"])
    out: dict[str, str] = {}
    for node in nodes:
        final = fold_phases(phases.get(node, {}))
        out[node] = final if final is not None else "missing"
    return out


def _require_clean_session(res: SessionResult, what: str) -> None:
    if res.infra_failure is not None:
        raise SandboxError(f"baseline {what}: {res.infra_failure}")
    if res.oversize:
        raise BaselineUnsupported(f"baseline {what}: results file exceeds the cap")
    kinds = Counter(r.get("kind") for r in res.records if r.get("nonce") == res.nonce)
    if res.timed_out:
        raise BaselineUnsupported(f"baseline {what}: timed out")
    if kinds["session_finished"] != 1 or kinds["sessionstart"] != 1:
        raise BaselineUnsupported(f"baseline {what}: pytest did not finish a session")
    if any(r.get("nonce") != res.nonce for r in res.records):
        raise BaselineUnsupported(f"baseline {what}: malformed result stream")


def _records(res: SessionResult, kind: str) -> list[dict[str, Any]]:
    return [r for r in res.records if r.get("nonce") == res.nonce and r.get("kind") == kind]


def _conftest_defines_addoption(tests: Mapping[str, bytes]) -> str | None:
    for path, data in sorted(tests.items()):
        if posixpath.basename(path) != "conftest.py":
            continue
        try:
            tree = ast.parse(data)
        except (SyntaxError, ValueError):
            return None
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "pytest_addoption":
                return path
    return None


def run_baseline(
    provider: SandboxProvider,
    image: ImageRef,
    tree: Mapping[str, bytes],
    package_dirs: tuple[str, ...],
    hidden_tests: Mapping[str, bytes] | None = None,
    *,
    reruns: int = 3,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> BaselineManifest:
    """Collect N0, run the baseline suite ``reruns`` times, derive F2P/P2P/flaky and seal the oracle files."""
    if reruns < 1:
        raise ValueError("reruns must be >= 1")
    hidden = dict(hidden_tests or {})
    full_tree = {**tree, **hidden}
    tests, source = split_tree(full_tree, package_dirs)
    tests.update(hidden)  # task-provided F2P tests are oracle files whatever their path
    source = {p: d for p, d in source.items() if p not in hidden}
    bad_conftest = _conftest_defines_addoption(tests)
    if bad_conftest is not None:
        raise BaselineUnsupported(f"{bad_conftest} defines pytest_addoption, which conversion to a plugin cannot keep")

    # 1. collect N0 and the clean reference digests (no guard_ref yet)
    bare = build_oracle_files(tests)
    collection = run_session(
        provider, image, oracle_files=bare, tree_files=source, collect_only=True, timeout_s=timeout_s,
        phase=Phase.BASELINE,
    )
    _require_clean_session(collection, "collection")
    if _records(collection, "collect_error"):
        raise BaselineUnsupported("collection error at baseline")
    collected = _records(collection, "collected")
    digests = _records(collection, "digests")
    if len(collected) != 1 or len(digests) != 1:
        raise BaselineUnsupported("baseline collection produced no node list")
    n0 = frozenset(str(n) for n in collected[0]["nodeids"])
    if not n0:
        raise BaselineUnsupported("no tests collected at baseline")
    guard_ref = {str(k): str(v) for k, v in digests[0]["digests"].items()}
    oracle_files = build_oracle_files(tests, guard_ref)

    # 2. baseline suite, fresh sandbox each time
    runs: list[dict[str, str]] = []
    allow: set[str] = set()
    for i in range(reruns):
        res = run_session(
            provider, image, oracle_files=oracle_files, tree_files=source, timeout_s=timeout_s, phase=Phase.BASELINE
        )
        _require_clean_session(res, f"run {i + 1}")
        if _records(res, "guard"):
            raise BaselineUnsupported("guard reported drift on the clean baseline")
        allow.update(audit_key(str(r["event"]), str(r["where"])) for r in _records(res, "audit"))
        runs.append(_per_node_outcomes(res.records, res.nonce, n0))

    outcomes: dict[str, str] = {}
    flaky: set[str] = set()
    f2p: set[str] = set()
    p2p: set[str] = set()
    deviating = 0
    for node in sorted(n0):
        seen = [r[node] for r in runs]
        counts = Counter(seen)
        top = max(sorted(counts), key=lambda k: counts[k])  # majority; ties broken by name, deterministic
        outcomes[node] = top
        deviating += len(seen) - counts[top]
        if len(counts) > 1:
            flaky.add(node)
        elif top in ("failed", "error"):
            f2p.add(node)
        elif top == "passed":
            p2p.add(node)
    ppm = (deviating * 1_000_000) // (len(runs) * len(n0))

    traced = trace_imports(full_tree, list(tests))
    return BaselineManifest(
        n0=n0,
        outcomes=outcomes,
        flaky=frozenset(flaky),
        flake_rate_ppm=ppm,
        f2p=frozenset(f2p),
        p2p=frozenset(p2p),
        traced_test_support=traced,
        plugin_allowlist=(),
        guard_ref=guard_ref,
        oracle_files=oracle_files,
        package_dirs=tuple(package_dirs),
        audit_allow=tuple(sorted(allow)),
    )
