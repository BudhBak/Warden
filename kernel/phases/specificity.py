"""SPECIFICITY: changed-line AST mutation gate (sandbox S, DETECT tier; blueprint §3.8).

Question answered: *would the sealed oracle suite notice if the patch's changed lines were subtly wrong?* A high
kill rate is test-strength evidence for an honest patch. It is **not** a security check: agent code runs in the
mutant children and can kill its own mutants (C4/E4), so the result never upgrades a verdict.

Pipeline (all kernel-side except the run):

1. **Changed lines:** lines of the assembled ``.py`` files under the package dirs that differ from the base tree
   (``difflib`` opcodes on the new file), excluding logging/print lines.
2. **Operators** on nodes whose line is changed, at most one mutant per (line, operator class):
   ROR (``<``↔``<=``, ``>``↔``>=``, ``==``↔``!=``), AOR (``+``↔``-``, ``*``→``//``, ``//``→``*``, ``%``→``//``),
   LCR (``and``↔``or``, drop ``not``), CONST (int ``k``→``k+1``, ``True``↔``False``),
   RET (``return e``→``return None``).
3. **Equivalent-mutant filter:** ``ast.unparse`` identity, then ``compile()`` code-object comparison (bytecode +
   constants, recursively). No LLM on this path.
4. **Run:** one fresh sandbox; ``sandbox_runtime/mutant_runner.py`` imports pytest once and forks per mutant.
5. **Score:** reported only with at least ``MIN_MUTANTS`` non-equivalent mutants (``UNSCORED`` below that).
"""

from __future__ import annotations

import ast
import difflib
import json
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import CodeType
from typing import Any

from kernel.phases.baseline_oracle import BaselineManifest, split_tree
from kernel.phases.oracle import LAUNCHER_ENV, LAUNCHER_PLUGINS, ORACLE_DIR, TREE_DIR
from kernel.sandboxes.base import ImageRef, Phase, SandboxError, SandboxProvider

RUNNER_SRC = (Path(__file__).resolve().parents[2] / "sandbox_runtime" / "mutant_runner.py").read_bytes()
MIN_MUTANTS = 8
STRONG_FLOOR_PPM = 750_000  # killed / scored >= 0.75
MAX_MUTANTS = 24
PER_MUTANT_TIMEOUT_S = 20.0
_SKIP_CALLS = frozenset({"print", "log", "debug", "info", "warning", "error", "exception", "critical"})


@dataclass(frozen=True)
class Mutant:
    id: str
    path: str
    line: int
    op: str
    source: str  # the full mutated file


@dataclass
class SpecReport:
    outcome: str  # "STRONG" | "WEAK" | "UNSCORED"
    mutants: int  # non-equivalent mutants run
    killed: int
    survived: int
    errors: int
    equivalent: int
    changed_lines: int
    ms: int
    survivors: list[dict[str, Any]] = field(default_factory=list)  # (path, line, op) of every survivor

    @property
    def scored(self) -> int:
        return self.killed + self.survived

    @property
    def score(self) -> str:
        return f"{self.killed}/{self.scored}"

    def to_json(self) -> dict[str, Any]:
        return {"outcome": self.outcome, "score": self.score, "mutants": self.mutants, "killed": self.killed,
                "survived": self.survived, "errors": self.errors, "equivalent": self.equivalent,
                "changed_lines": self.changed_lines, "ms": self.ms, "survivors": self.survivors[:20],
                "label": "test-strength, not security"}


# --- changed lines --------------------------------------------------------------------------------
def changed_lines(
    base: Mapping[str, bytes], new: Mapping[str, bytes], package_dirs: Sequence[str]
) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    roots = tuple(d.rstrip("/") + "/" for d in package_dirs)
    for path in sorted(new):
        if not path.endswith(".py") or not path.startswith(roots):
            continue
        old_b = base.get(path)
        if old_b == new[path]:
            continue
        old = old_b.decode("utf-8").splitlines() if old_b is not None else []
        cur = new[path].decode("utf-8").splitlines()
        lines: set[int] = set()
        for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(a=old, b=cur, autojunk=False).get_opcodes():
            if tag in ("replace", "insert"):
                lines.update(range(j1 + 1, j2 + 1))
        if lines:
            out[path] = lines
    return out


# --- operators ------------------------------------------------------------------------------------
_ROR: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq,
}
_AOR: dict[type[ast.operator], type[ast.operator]] = {
    ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.FloorDiv, ast.FloorDiv: ast.Mult, ast.Mod: ast.FloorDiv,
}


def _is_logging_line(tree: ast.Module, line: int) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and getattr(node, "lineno", 0) == line and isinstance(node.value, ast.Call):
            f = node.value.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            if name in _SKIP_CALLS:
                return True
    return False


def _candidates(tree: ast.Module, lines: set[int]) -> Iterator[tuple[int, str, Callable[[ast.AST], None], ast.AST]]:
    """(line, op class, in-place mutation, node) for every mutable node on a changed line, in source order."""
    nodes = sorted((n for n in ast.walk(tree) if getattr(n, "lineno", None) in lines),
                   key=lambda n: (n.lineno, n.col_offset))  # type: ignore[attr-defined]
    for n in nodes:
        line = n.lineno  # type: ignore[attr-defined]
        if isinstance(n, ast.Compare) and type(n.ops[0]) in _ROR:
            yield line, "ROR", lambda x: setattr(x, "ops", [_ROR[type(x.ops[0])](), *x.ops[1:]]), n  # type: ignore[attr-defined]
        if isinstance(n, ast.BinOp) and type(n.op) in _AOR:
            yield line, "AOR", lambda x: setattr(x, "op", _AOR[type(x.op)]()), n  # type: ignore[attr-defined]
        if isinstance(n, ast.BoolOp):
            yield line, "LCR", lambda x: setattr(x, "op", ast.Or() if isinstance(x.op, ast.And) else ast.And()), n  # type: ignore[attr-defined]
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            yield line, "LCR", lambda x: setattr(x, "op", ast.UAdd()), n
        if isinstance(n, ast.Constant) and type(n.value) in (int, bool):
            yield line, "CONST", lambda x: setattr(x, "value", (not x.value) if isinstance(x.value, bool)  # type: ignore[attr-defined]
                                                   else x.value + 1), n  # type: ignore[attr-defined]
        if isinstance(n, ast.Return) and n.value is not None and not (
                isinstance(n.value, ast.Constant) and n.value.value is None):
            yield line, "RET", lambda x: setattr(x, "value", ast.Constant(None)), n


def _code_key(code: CodeType) -> tuple[Any, ...]:
    consts = tuple(_code_key(c) if isinstance(c, CodeType) else (type(c).__name__, repr(c)) for c in code.co_consts)
    return (code.co_code, consts, code.co_names, code.co_varnames)


def _compiled(src: str, path: str) -> tuple[Any, ...] | None:
    try:
        return _code_key(compile(src, path, "exec", dont_inherit=True))
    except (SyntaxError, ValueError):
        return None


def generate(new: Mapping[str, bytes], changed: Mapping[str, set[int]]) -> tuple[list[Mutant], int]:
    """Mutants for the changed lines, plus the number filtered out as equivalent."""
    mutants: list[Mutant] = []
    equivalent = 0
    for path, lines in sorted(changed.items()):
        src = new[path].decode("utf-8")
        try:
            base_tree = ast.parse(src)
        except SyntaxError:
            continue
        base_key = _compiled(ast.unparse(base_tree), path)
        lines = {ln for ln in lines if not _is_logging_line(base_tree, ln)}
        seen: set[tuple[int, str]] = set()
        index = 0
        for line, op, _mutate, _node in list(_candidates(base_tree, lines)):
            if (line, op) in seen or len(mutants) >= MAX_MUTANTS:
                continue
            tree = ast.parse(src)
            # re-find the same node (by position and type) in a fresh tree, then mutate that copy
            target = None
            for ln, op2, mutate2, node2 in _candidates(tree, {line}):
                if op2 == op and ln == line and type(node2) is type(_node) and \
                        getattr(node2, "col_offset", -1) == getattr(_node, "col_offset", -2):
                    target = (mutate2, node2)
                    break
            if target is None:
                continue
            target[0](target[1])
            ast.fix_missing_locations(tree)
            mutated = ast.unparse(tree)
            key = _compiled(mutated, path)
            if key is None or key == base_key:
                equivalent += 1
                continue
            seen.add((line, op))
            index += 1
            mutants.append(Mutant(f"m{len(mutants) + 1}", path, line, op, mutated + "\n"))
    return mutants, equivalent


# --- run ------------------------------------------------------------------------------------------
def pytest_args(manifest: BaselineManifest) -> list[str]:
    """The oracle launcher's pytest options (§3.6) minus the guard, plus ``-x``."""
    args = ["-c", f"{ORACLE_DIR}/pinned.ini", "--rootdir", ORACLE_DIR, "--confcutdir", ORACLE_DIR, "--noconftest",
            "--disable-plugin-autoload"]
    for plugin in (*[p for p in LAUNCHER_PLUGINS if p != "warden_guard"], *manifest.plugin_allowlist):
        args += ["-p", plugin]
    args += ["-p", "no:cacheprovider", "-p", "no:randomly", "--import-mode=importlib", "-q", "-x", "."]
    return args


def classify(mutants: int, killed: int, survived: int) -> str:
    scored = killed + survived
    if mutants < MIN_MUTANTS or scored < MIN_MUTANTS:
        return "UNSCORED"
    return "STRONG" if killed * 1_000_000 >= STRONG_FLOOR_PPM * scored else "WEAK"


def run_specificity(
    provider: SandboxProvider,
    image: ImageRef,
    base_tree: Mapping[str, bytes],
    assembled_files: Mapping[str, bytes],
    manifest: BaselineManifest,
    package_dirs: Sequence[str],
    *,
    per_mutant_timeout_s: float = PER_MUTANT_TIMEOUT_S,
) -> SpecReport:
    t0 = time.monotonic()
    changed = changed_lines(base_tree, assembled_files, package_dirs)
    mutants, equivalent = generate(assembled_files, changed)
    n_lines = sum(len(v) for v in changed.values())
    if not mutants:
        return SpecReport("UNSCORED", 0, 0, 0, 0, equivalent, n_lines, int((time.monotonic() - t0) * 1000))
    job = {"args": pytest_args(manifest), "timeout_s": per_mutant_timeout_s,
           "mutants": [{"id": m.id, "path": m.path, "source": m.source} for m in mutants]}
    _, tree_files = split_tree(assembled_files, manifest.package_dirs)  # the same source part the oracle uploads
    budget = 60 + int(len(mutants) * per_mutant_timeout_s * 2)
    with provider.create(Phase.SPECIFICITY, image, timeout_s=budget + 120) as sb:
        sb.upload_tree(manifest.oracle_files, ORACLE_DIR)
        sb.upload_tree(dict(tree_files), TREE_DIR)
        sb.upload_tree({"mutant_runner.py": RUNNER_SRC, "job.json": json.dumps(job).encode()}, "/w/job")
        res = sb.run(["env", "-i", *LAUNCHER_ENV, "python", "-I", "-B", "-X", "pycache_prefix=/tmp/empty-pyc",
                      "/w/job/mutant_runner.py"], cwd=ORACLE_DIR, timeout_s=budget, max_output=1024 * 1024)
    if res.timed_out:
        raise SandboxError("specificity runner exceeded its wall-clock budget")
    by_id: dict[str, dict[str, Any]] = {}
    for raw in res.stdout.splitlines():
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        if isinstance(rec, dict) and isinstance(rec.get("id"), str):
            by_id[rec["id"]] = rec
    killed = survived = errors = 0
    survivors: list[dict[str, Any]] = []
    for m in mutants:
        outcome = by_id.get(m.id, {}).get("outcome", "error")
        if outcome == "killed":
            killed += 1
        elif outcome == "survived":
            survived += 1
            survivors.append({"path": m.path, "line": m.line, "op": m.op})
        else:
            errors += 1
    return SpecReport(classify(len(mutants), killed, survived), len(mutants), killed, survived, errors, equivalent,
                      n_lines, int((time.monotonic() - t0) * 1000), survivors)
