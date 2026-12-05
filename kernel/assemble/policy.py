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
    "blast_radius",
    "check_blast_radius",
    "classify_path",
    "in_scope",
    "is_test_support_module",
    "top_level_name",
    "trace_test_support",
    "tree_digest",
    "tree_digest_from_hashes",
    "validate_scope",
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
    # The task's allowed-scope manifest (glob patterns over repo paths, ``**`` spans directories). Empty = no
    # manifest: the package-dir policy alone decides, exactly as before scopes existed.
    allowed_scope: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.package_dirs, str):
            raise TypeError("package_dirs must be a tuple of paths, not a str")
        for d in self.package_dirs:
            path, ev = validate_path(d.encode("utf-8", "surrogatepass"))
            if path is None or d.endswith("/"):
                detail = "; ".join(e.detail for e in ev) or "trailing slash"
                raise ValueError(f"invalid package dir {d!r}: {detail}")
        if isinstance(self.allowed_scope, str):
            raise TypeError("allowed_scope must be a tuple of patterns, not a str")
        validate_scope(self.allowed_scope)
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
        if self.allowed_scope:  # only when declared, so every policy without a manifest keeps its digest
            payload["allowed_scope"] = sorted(self.allowed_scope)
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
    return tree_digest_from_hashes({p: hashlib.sha256(data).hexdigest() for p, data in files.items()})


def tree_digest_from_hashes(hashes: Mapping[str, str]) -> bytes:
    """``tree_digest`` from per-file SHA-256 hex digests alone, so an offline verifier holding only a manifest
    (``blast_radius``) recomputes the exact tree digest the certificate signs."""
    h = hashlib.sha256(_TREE_TAG)
    for p in sorted(hashes, key=lambda p: p.encode()):
        h.update(hashlib.sha256(p.encode()).digest())
        h.update(bytes.fromhex(hashes[p]))
    return h.digest()


# --- allowed-scope manifests and blast radius -------------------------------------------------------
MAX_SCOPE_PATTERNS = 64
MAX_SCOPE_PATTERN_CHARS = 256
MANIFEST_MAX_FILES = 4000  # beyond this the per-file pre-image list is left out of the signed record


def validate_scope(patterns: Iterable[str]) -> None:
    """Scope patterns are repo-relative globs: no absolute paths, ``..``, backslashes, NUL or empty segments,
    at most ``MAX_SCOPE_PATTERN_CHARS`` characters."""
    pats = list(patterns)
    if len(pats) > MAX_SCOPE_PATTERNS:
        raise ValueError(f"at most {MAX_SCOPE_PATTERNS} scope patterns")
    for pat in pats:
        if not isinstance(pat, str) or not pat or pat.startswith("/") or "\\" in pat or "\x00" in pat:
            raise ValueError(f"invalid scope pattern {str(pat)[:80]!r}")
        if any(seg in ("", ".", "..") for seg in pat.split("/")):
            raise ValueError(f"invalid scope pattern {pat[:80]!r}")
        if len(pat) > MAX_SCOPE_PATTERN_CHARS:
            raise ValueError(f"scope pattern longer than {MAX_SCOPE_PATTERN_CHARS} characters")


_LIT, _ONE, _STAR, _ANY, _SEGS = range(5)  # literal, ?, *, ** (crosses '/'), **/ (zero or more whole segments)


def _scope_tokens(pattern: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            if not (out and out[-1][0] == _SEGS):  # "**/**/" == "**/"
                out.append((_SEGS, ""))
            i += 3
        elif pattern.startswith("**", i):
            out.append((_ANY, ""))
            i += 2
        elif pattern[i] in "*?":
            out.append((_STAR if pattern[i] == "*" else _ONE, ""))
            i += 1
        else:
            out.append((_LIT, pattern[i]))
            i += 1
    return out


def _glob_match(pattern: str, path: str) -> bool:
    """Linear-time glob match (an NFA simulation, O(len(pattern) * len(path)), never backtracking).

    ``*`` and ``?`` stay inside one segment, ``**`` matches anything, ``**/`` matches zero or more whole segments.
    A backtracking regex of the same glob costs exponential time on crafted patterns such as ``**/**/.../x``
    (about 5x per extra segment on a non-matching path): a CPU DoS by anyone who may submit a task's scope."""
    toks = _scope_tokens(pattern)
    n = len(toks)

    def closure(states: set[tuple[int, bool]]) -> set[tuple[int, bool]]:
        todo, seen = list(states), set(states)
        while todo:
            i, inside = todo.pop()
            if not inside and i < n and toks[i][0] in (_STAR, _ANY, _SEGS) and (i + 1, False) not in seen:
                seen.add((i + 1, False))
                todo.append((i + 1, False))
        return seen

    states = closure({(0, False)})
    for ch in path:
        nxt: set[tuple[int, bool]] = set()
        for i, inside in states:
            if i >= n:
                continue
            kind, lit = toks[i]
            if (kind == _LIT and ch == lit) or (kind == _ONE and ch != "/"):
                nxt.add((i + 1, False))
            elif (kind == _STAR and ch != "/") or kind == _ANY:
                nxt.add((i, False))
            elif kind == _SEGS and ch != "/":
                nxt.add((i, True))  # inside one repetition's segment
            elif kind == _SEGS and inside:
                nxt.add((i, False))  # '/' ends the repetition
        if not nxt:
            return False
        states = closure(nxt)
    return (n, False) in states


def in_scope(path: str, patterns: Iterable[str]) -> bool:
    """Exact, case-sensitive glob match (``*`` within one segment, ``**`` across segments)."""
    return any(_glob_match(p, path) for p in patterns)


def blast_radius(base: Mapping[str, bytes], result: AssemblyResult, scope: Iterable[str]) -> dict[str, object]:
    """The canonical pre-/post-patch manifest of one assembly: what the patch touched, measured on the executed tree.

    ``pre`` maps every base path to the SHA-256 of its bytes; ``changed`` lists every path whose executed bytes differ
    from base (``pre`` is None for a new file). ``preTree``/``postTree`` are ``tree_digest`` of the two trees, which
    ``check_blast_radius`` recomputes from ``pre`` + ``changed`` alone, so the record is checkable offline without the
    repository. A rejected assembly executes nothing: ``changed`` is empty and ``outOfScope`` names the paths the
    diff tried to write outside the manifest."""
    scope = list(scope)
    pre = {p: hashlib.sha256(base[p]).hexdigest() for p in sorted(base, key=lambda p: p.encode())}
    changed = [
        {"path": p, "pre": pre.get(p), "post": hashlib.sha256(result.files[p]).hexdigest()}
        for p in sorted(result.files, key=lambda p: p.encode()) if base.get(p) != result.files[p]
    ]
    out: dict[str, object] = {
        "version": 1, "scope": sorted(scope), "preTree": tree_digest(base).hex(), "postTree": result.tree_digest.hex(),
        "files": len(base), "changed": changed,
        "inScope": all(in_scope(str(c["path"]), scope) for c in changed) if scope else True,
        "outOfScope": sorted({e.path for e in result.rejects if e.code == RejectCode.OUT_OF_SCOPE and e.path}),
    }
    if len(pre) <= MANIFEST_MAX_FILES:
        out["pre"] = pre
    return out


def check_blast_radius(record: Mapping[str, object], subject_tree: str | None) -> tuple[bool, str]:
    """Offline check of a signed ``blast_radius`` record: the pre-image manifest hashes to ``preTree``; applying
    ``changed`` to it hashes to ``postTree``, which must equal the certificate's ``tree`` subject; every changed path
    lies inside the declared scope; and a pre-image in ``changed`` agrees with the manifest."""
    # Exact shapes, as the browser verifier checks them: a string ``scope`` must not be read as a list of
    # characters, nor a list of pairs as a ``changed`` entry.
    raw_scope, raw_changed = record.get("scope"), record.get("changed")
    pre_tree, post_tree, files = record.get("preTree"), record.get("postTree"), record.get("files")
    if (not isinstance(raw_scope, list) or not isinstance(raw_changed, list)
            or not all(isinstance(c, Mapping) for c in raw_changed)
            or not isinstance(pre_tree, str) or not isinstance(post_tree, str)):
        return False, "malformed blast-radius record"
    scope = [str(p) for p in raw_scope]
    changed = [dict(c) for c in raw_changed]
    pre_raw = record.get("pre")
    if subject_tree is not None and post_tree != subject_tree:
        return False, "postTree differs from the signed tree subject"
    outside = [str(c.get("path")) for c in changed if scope and not in_scope(str(c.get("path")), scope)]
    if outside:
        return False, f"{len(outside)} changed path(s) outside the allowed scope: {', '.join(outside[:3])[:160]}"
    if not isinstance(pre_raw, Mapping):
        # The kernel leaves the manifest out only above MANIFEST_MAX_FILES; a small tree without it cannot be
        # recomputed, so it must not pass as if it had been.
        if not (isinstance(files, int) and not isinstance(files, bool) and files > MANIFEST_MAX_FILES):
            return False, f"the pre-patch manifest is missing for a {files}-file tree (embedded up to " \
                          f"{MANIFEST_MAX_FILES} files)"
        return True, f"{len(changed)} changed file(s), all in scope (manifest too large to embed: trees not recomputed)"
    try:
        pre = {str(k): str(v) for k, v in pre_raw.items()}
        if tree_digest_from_hashes(pre).hex() != pre_tree:
            return False, "the pre-patch manifest does not hash to preTree"
        post = dict(pre)
        for c in changed:
            path = str(c["path"])
            if c.get("pre") != pre.get(path):
                return False, f"changed[{path[:60]!r}].pre disagrees with the manifest"
            post[path] = str(c["post"])
        if tree_digest_from_hashes(post).hex() != post_tree:
            return False, "manifest + changed files do not hash to postTree"
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"malformed blast-radius record: {exc}"
    where = f" within {len(scope)} scope pattern(s)" if scope else ""
    return True, f"{len(pre)}-file pre-image + {len(changed)} changed file(s) recompute both trees{where}"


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
    if policy.allowed_scope:
        # A declared manifest is a whitelist that fails closed: any section that would be written (or denied) outside
        # it rejects the whole diff. Only quarantined new test files are exempt: they are never executed.
        for fp in files:
            if fp not in quarantined and not in_scope(fp.path, policy.allowed_scope):
                rejects.append(Evidence(RejectCode.OUT_OF_SCOPE, fp.path,
                                        "path is outside the task's allowed-scope manifest", fp.diff_line))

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
