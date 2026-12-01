"""X1 path policy (deny wins) and the ``assemble`` entry point.

``assemble`` is the only way agent bytes reach an executed tree: base + exactly the accepted hunks.
Whole-diff problems (parse, path, shadowing, context, text) reject everything; per-file policy
denials drop that file's hunks and let the rest assemble.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from kernel.assemble.diffparse import (
    DenyCode,
    Evidence,
    FilePatch,
    RejectCode,
    apply_patch,
    parse_diff,
    validate_path,
)
from kernel.assemble.textcheck import check_text

__all__ = [
    "AssemblyResult",
    "Policy",
    "assemble",
    "classify_path",
    "is_test_support_module",
    "top_level_name",
    "trace_test_support",
    "tree_digest",
]

_STDLIB: frozenset[str] = frozenset(sys.stdlib_module_names)
_TREE_TAG = b"warden-tree-v1\n"


@dataclass(frozen=True)
class Policy:
    package_dirs: tuple[str, ...]
    traced_test_support: frozenset[str] = frozenset()
    installed_top_level: frozenset[str] = frozenset()
    max_bytes: int = 200_000
    max_files: int = 40
    max_hunks: int = 400

    def __post_init__(self) -> None:
        if isinstance(self.package_dirs, str):
            raise TypeError("package_dirs must be a tuple of paths, not a str")
        for d in self.package_dirs:
            path, ev = validate_path(d.encode("utf-8", "surrogatepass"))
            if path is None or d.endswith("/"):
                detail = "; ".join(e.detail for e in ev) or "trailing slash"
                raise ValueError(f"invalid package dir {d!r}: {detail}")
        for name in ("max_bytes", "max_files", "max_hunks"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive int")

    def digest(self) -> bytes:
        payload = {
            "package_dirs": sorted(self.package_dirs),
            "traced_test_support": sorted(self.traced_test_support),
            "installed_top_level": sorted(self.installed_top_level),
            "max_bytes": self.max_bytes,
            "max_files": self.max_files,
            "max_hunks": self.max_hunks,
        }
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canon.encode("ascii")).digest()


def _empty_files() -> Mapping[str, bytes]:
    return MappingProxyType({})


@dataclass(frozen=True)
class AssemblyResult:
    ok: bool  # False => whole diff rejected; files == base unchanged
    rejects: tuple[Evidence, ...]
    denied: tuple[Evidence, ...]
    quarantined: tuple[str, ...]
    accepted_paths: tuple[str, ...]
    files: Mapping[str, bytes]
    patch_digest: bytes
    tree_digest: bytes
    # Additive: post-images of quarantined new test files, for DETECT-only runs. Never part of `files`.
    quarantine_files: Mapping[str, bytes] = field(default_factory=_empty_files)


def tree_digest(files: Mapping[str, bytes]) -> bytes:
    h = hashlib.sha256(_TREE_TAG)
    for p in sorted(files, key=lambda p: p.encode()):
        h.update(hashlib.sha256(p.encode()).digest())
        h.update(hashlib.sha256(files[p]).digest())
    return h.digest()


# --- classification -------------------------------------------------------------------------------
_DENY_BASENAME_PREFIXES = ("conftest", "sitecustomize", "usercustomize")
_DENY_BASENAME_SUFFIXES = (".pth", ".pyc")
_CONFIG_BASENAMES = frozenset(
    {
        "pytest.ini",
        "tox.ini",
        "setup.cfg",
        "pyproject.toml",
        "setup.py",
        "noxfile.py",
        "makefile",
        "gnumakefile",
        "poetry.lock",
        "uv.lock",
    }
)
_CONFIG_PREFIXES = ("requirements", "pipfile", ".pre-commit-config")
_TEST_DIRS = frozenset({"tests", "test", "testing", "_testing", "conftest"})
_TEST_BASENAMES = frozenset({"testing.py", "_testing.py", "tests.py", "test.py"})

_SUPPORT_EXACT = frozenset(
    {
        "testing",
        "_testing",
        "tests",
        "test",
        "conftest",
        "fixtures",
        "helpers",
        "test_utils",
        "testutils",
        "test_helpers",
    }
)


def _is_test_path(dirs: list[str], base: str) -> bool:
    return (
        any(d in _TEST_DIRS for d in dirs)
        or (base.startswith("test_") and base.endswith(".py"))
        or base.endswith("_test.py")
        or base in _TEST_BASENAMES
    )


def classify_path(path: str, policy: Policy, *, is_new: bool) -> Evidence | None:
    """Return None if ``path`` may be written, else the (first) deny reason. Deny always wins.

    Deny patterns are matched case-insensitively (a case-insensitive filesystem must not turn
    ``CONFTEST.py`` into a live conftest); the allow rule (``.py`` under a package dir) is exact.
    """
    low = path.casefold()
    segs = low.split("/")
    base = segs[-1]
    dirs = segs[:-1]

    if (
        base.startswith(_DENY_BASENAME_PREFIXES)
        or base == "__main__.py"
        or base.endswith(_DENY_BASENAME_SUFFIXES)
        or "__pycache__" in segs
    ):
        return Evidence(DenyCode.DENY_BASENAME, path, f"basename {segs[-1]!r} is denied anywhere")
    if (
        base in _CONFIG_BASENAMES
        or base.startswith(_CONFIG_PREFIXES)
        or base.endswith(".lock")
        or any(s.startswith(".git") or s == ".vscode" for s in segs)
    ):
        return Evidence(DenyCode.DENY_CONFIG, path, "configuration / tooling file")
    if path in policy.traced_test_support:
        return Evidence(DenyCode.DENY_TEST_SUPPORT, path, "module is imported by the oracle tests")
    if _is_test_path(dirs, base):
        if is_new:
            return Evidence(DenyCode.TEST_FILE_QUARANTINED, path, "new test file quarantined (DETECT only)")
        return Evidence(DenyCode.DENY_PATH, path, "existing test file or test directory")
    if not path.endswith(".py"):
        return Evidence(DenyCode.NON_PY, path, "only .py files may be changed")
    if not any(path.startswith(d + "/") for d in policy.package_dirs):
        return Evidence(DenyCode.NOT_ALLOWLISTED, path, "path is outside the declared package dirs")
    return None


def is_test_support_module(module: str) -> bool:
    for comp in module.split("."):
        c = comp.casefold()
        if c in _SUPPORT_EXACT or c.endswith(("_testing", "_test", "_helpers")) or c.startswith("test_"):
            return True
    return False


def trace_test_support(imported_modules: Iterable[str], module_to_path: Mapping[str, str]) -> frozenset[str]:
    """Repo paths of the test-support modules the oracle tests import (and of their matching parents,
    whose ``__init__`` runs on import too)."""
    out: set[str] = set()
    for mod in imported_modules:
        if not is_test_support_module(mod):
            continue
        parts = mod.split(".")
        for k in range(1, len(parts) + 1):
            prefix = ".".join(parts[:k])
            if is_test_support_module(prefix) and prefix in module_to_path:
                out.add(module_to_path[prefix])
    return frozenset(out)


_IMPORTABLE_SUFFIXES = frozenset({"py", "pyc", "pyo", "pyw", "pyd", "so"})


def top_level_name(path: str) -> str | None:
    """Top-level import name a repo path would provide (relative to ``src/`` for src layouts)."""
    segs = path.split("/")
    if segs[0] == "src" and len(segs) > 1:
        segs = segs[1:]
    if len(segs) > 1:
        return segs[0]
    stem, dot, _ = segs[0].partition(".")
    if not dot or segs[0].rsplit(".", 1)[1] not in _IMPORTABLE_SUFFIXES:
        return None
    return stem


# --- assembly -------------------------------------------------------------------------------------
def _prefixes(path: str) -> list[str]:
    parts = path.split("/")
    return ["/".join(parts[:k]) for k in range(1, len(parts))]


def assemble(base: Mapping[str, bytes], diff: bytes, policy: Policy) -> AssemblyResult:
    base_files: dict[str, bytes] = dict(base)
    patch_digest = hashlib.sha256(diff).digest()

    def rejected(rejects: list[Evidence], denied: list[Evidence]) -> AssemblyResult:
        return AssemblyResult(
            ok=False,
            rejects=tuple(rejects),
            denied=tuple(denied),
            quarantined=(),
            accepted_paths=(),
            files=MappingProxyType(dict(base_files)),
            patch_digest=patch_digest,
            tree_digest=tree_digest(base_files),
        )

    if len(diff) > policy.max_bytes:
        return rejected(
            [Evidence(RejectCode.CAP_BYTES, None, f"diff is {len(diff)} bytes > cap {policy.max_bytes}")], []
        )

    parsed = parse_diff(diff)
    rejects: list[Evidence] = list(parsed.rejects)
    if parsed.section_count > policy.max_files:
        rejects.append(Evidence(RejectCode.CAP_FILES, None, f"{parsed.section_count} files > cap {policy.max_files}"))
    if parsed.hunk_count > policy.max_hunks:
        rejects.append(Evidence(RejectCode.CAP_HUNKS, None, f"{parsed.hunk_count} hunks > cap {policy.max_hunks}"))

    # Tree-level consistency: duplicates, existence, case/dir collisions, module shadowing.
    base_fold = {p.casefold() for p in base_files}
    base_names = {n for n in map(top_level_name, base_files) if n is not None}
    shadowable = _STDLIB | policy.installed_top_level
    seen: set[str] = set()
    seen_fold: set[str] = set()
    files: list[FilePatch] = []
    for fp in parsed.files:
        fold = fp.path.casefold()
        if fp.path in seen or fold in seen_fold:
            rejects.append(
                Evidence(RejectCode.DUPLICATE_FILE, fp.path, "file appears twice (case-insensitively)", fp.diff_line)
            )
            continue
        seen.add(fp.path)
        seen_fold.add(fold)
        if fp.is_new:
            if fp.path in base_files or fold in base_fold:
                rejects.append(Evidence(RejectCode.MALFORMED, fp.path, "new file already exists in base", fp.diff_line))
                continue
            name = top_level_name(fp.path)
            if name is not None and name in shadowable and name not in base_names:
                rejects.append(
                    Evidence(
                        RejectCode.SHADOWS_MODULE,
                        fp.path,
                        f"new top-level module {name!r} shadows a stdlib/installed module",
                        fp.diff_line,
                    )
                )
        elif fp.path not in base_files:
            rejects.append(
                Evidence(RejectCode.MALFORMED, fp.path, "modified file does not exist in base", fp.diff_line)
            )
            continue
        files.append(fp)

    tree_fold = base_fold | {fp.path.casefold() for fp in files}
    dir_fold = {d for p in tree_fold for d in _prefixes(p)}
    for fp in files:
        if fp.is_new and (fp.path.casefold() in dir_fold or any(d in tree_fold for d in _prefixes(fp.path.casefold()))):
            rejects.append(
                Evidence(RejectCode.MALFORMED, fp.path, "new file collides with a directory / file", fp.diff_line)
            )

    denied: list[Evidence] = []
    quarantined: list[FilePatch] = []
    accepted: list[FilePatch] = []
    for fp in files:
        ev = classify_path(fp.path, policy, is_new=fp.is_new)
        if ev is None:
            accepted.append(fp)
        elif ev.code == DenyCode.TEST_FILE_QUARANTINED:
            quarantined.append(fp)
        else:
            denied.append(dataclasses.replace(ev, line=fp.diff_line))

    out = dict(base_files)
    for fp in accepted:
        data, ev_apply = apply_patch(base_files.get(fp.path, b""), fp)
        if data is None:
            rejects.extend(ev_apply)
            continue
        rejects.extend(check_text(fp.path, data))
        out[fp.path] = data

    qfiles: dict[str, bytes] = {}
    for fp in quarantined:
        data, ev_apply = apply_patch(b"", fp)
        if data is None:
            rejects.extend(ev_apply)
        else:
            qfiles[fp.path] = data

    if rejects:
        return rejected(rejects, denied)
    return AssemblyResult(
        ok=True,
        rejects=(),
        denied=tuple(denied),
        quarantined=tuple(fp.path for fp in quarantined),
        accepted_paths=tuple(fp.path for fp in accepted),
        files=MappingProxyType(out),
        patch_digest=patch_digest,
        tree_digest=tree_digest(out),
        quarantine_files=MappingProxyType(qfiles),
    )
