"""ORACLE (sandbox B): fixed-argv pytest run, fd-3 JSONL results, strict classification (blueprint §3.3, §3.6).

``build_launcher_argv`` reproduces the §3.6 command. ``run_session`` executes it in a fresh sandbox and reads
the results file back. ``classify`` is a pure function from the record stream to an FSM event; it implements
rows 10 to 15 of the state machine. Everything the sandbox returns is untrusted data: a record that is not a
well-formed JSON object carrying the run's nonce, an unknown record kind, a duplicate, a canary that passed,
an audit hit or a digest drift is TAMPER; the pytest exit code is never consulted.

Where the process ends decides the death classes (rows 14 and 15):

* no ``sessionstart`` record (the guard reports it before the agent tree is importable) and no other
  evidence of tampering: INFRA_PRE_IMPORT;
* ``sessionstart`` seen and the launcher hit its wall-clock limit: DEATH_POST_IMPORT;
* ``sessionstart`` seen, no limit hit, but no ``session_finished`` sentinel: the interpreter ended on its own
  (``os._exit``, a crash, a signal). pytest never skips its finish hooks, so this is not an ordinary failure:
  it is TAMPER. An honest crash is indistinguishable from ``os._exit(0)`` and is treated the same way.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from kernel.fsm import Ev
from kernel.sandboxes.base import ExecResult, ImageRef, Phase, SandboxError, SandboxProvider
from kernel.verdict import NodeStatus, Verdict, map_outcomes

if TYPE_CHECKING:
    from kernel.phases.baseline_oracle import BaselineManifest

ORACLE_DIR = "/w/oracle"
TREE_DIR = "/w/tree"
RESULTS_DIR = "/tmp/r"  # noqa: S108 -- path inside the sandbox
MAX_RESULTS_BYTES = 8 * 1024 * 1024
DEFAULT_TIMEOUT_S = 300.0
_OUTER_GRACE_S = 30.0
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_MAX_LISTED = 50

LAUNCHER_ENV: tuple[str, ...] = (
    "PATH=/usr/bin:/bin:/usr/local/bin",
    "HOME=/nonexistent",
    "PYTHONHASHSEED=0",
    "LANG=C.UTF-8",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
)
LAUNCHER_PLUGINS: tuple[str, ...] = ("warden_guard", "oracle_fixtures")

KNOWN_KINDS = frozenset(
    {
        "boot", "exit", "audit", "digests", "sessionstart", "collected", "canaries", "report", "canary",
        "collect_error", "guard", "session_finished",
    }
)
_WHENS = ("setup", "call", "teardown")


# --- launcher -------------------------------------------------------------------------------------
def build_launcher_argv(
    *,
    plugin_allowlist: Sequence[str] = (),
    targets: Sequence[str] = (".",),
    collect_only: bool = False,
) -> list[str]:
    """The §3.6 command, run with cwd ``/w/oracle``. ``targets`` are pytest node ids or paths relative to it."""
    argv: list[str] = [
        "env", "-i", *LAUNCHER_ENV,
        "python", "-I", "-B", "-X", "pycache_prefix=/tmp/empty-pyc",
        "-c", "import warden_boot; warden_boot.main()",
        "-c", f"{ORACLE_DIR}/pinned.ini",
        "--rootdir", ORACLE_DIR,
        "--confcutdir", ORACLE_DIR,
        "--noconftest",
        "--disable-plugin-autoload",
    ]
    for plugin in (*LAUNCHER_PLUGINS, *plugin_allowlist):
        argv += ["-p", plugin]
    argv += [
        "-p", "no:cacheprovider", "-p", "no:randomly",
        "--import-mode=importlib",
        "--basetemp", "/tmp/bt",  # noqa: S108
        "-q",
    ]
    if collect_only:
        argv.append("--collect-only")
    argv += list(targets)
    return argv


def results_path(nonce: str) -> str:
    if not _NONCE_RE.match(nonce):
        raise ValueError("nonce must be 32 lowercase hex characters")
    return f"{RESULTS_DIR}/{nonce}.jsonl"


def wrap_with_results_channel(argv: Sequence[str], nonce: str, timeout_s: float) -> list[str]:
    """Open fd 3 on the per-run results file, then exec the launcher under a wall-clock limit.

    The limit lives *inside* the sandbox so that a hang leaves the results file readable; the sandbox-level
    timeout (which destroys the machine and the file) is only a backstop.
    """
    path = results_path(nonce)
    script = f'mkdir -p {RESULTS_DIR} && exec 3>>{path} && exec "$@"'
    return ["sh", "-c", script, "sh", "timeout", "-s", "KILL", str(max(1, int(timeout_s))), *argv]


# --- sessions -------------------------------------------------------------------------------------
@dataclass(frozen=True)
class SessionResult:
    nonce: str
    records: list[dict[str, Any]]
    timed_out: bool  # the in-sandbox wall-clock limit fired
    infra_failure: str | None  # provider/sandbox failure that cost us the results file
    oversize: bool
    duration_ms: int
    exit_code: int


def parse_results(raw: bytes) -> list[dict[str, Any]]:
    """Strict JSONL. A line that is not a JSON object becomes a ``malformed`` marker (-> TAMPER)."""
    out: list[dict[str, Any]] = []
    if not raw:
        return out
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    else:
        out.append({"kind": "malformed", "lineno": len(lines), "why": "unterminated last line"})
        lines.pop()
    for i, line in enumerate(lines, start=1):
        try:
            rec = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            out.append({"kind": "malformed", "lineno": i, "why": "not JSON"})
            continue
        if not isinstance(rec, dict):
            out.append({"kind": "malformed", "lineno": i, "why": "not an object"})
            continue
        out.append(rec)
    return out


def run_session(
    provider: SandboxProvider,
    image: ImageRef,
    *,
    oracle_files: Mapping[str, bytes],
    tree_files: Mapping[str, bytes],
    plugin_allowlist: Sequence[str] = (),
    targets: Sequence[str] = (".",),
    collect_only: bool = False,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    phase: Phase = Phase.ORACLE,
) -> SessionResult:
    """One fresh sandbox, one pytest process, one results file (X3)."""
    nonce = secrets.token_hex(16)
    argv = wrap_with_results_channel(
        build_launcher_argv(plugin_allowlist=plugin_allowlist, targets=targets, collect_only=collect_only),
        nonce,
        timeout_s,
    )
    path = results_path(nonce)
    start = time.monotonic()

    def elapsed() -> int:
        return int((time.monotonic() - start) * 1000)

    try:
        with provider.create(phase, image, timeout_s=int(timeout_s + _OUTER_GRACE_S) + 90) as sb:
            sb.upload_tree(oracle_files, ORACLE_DIR)
            if tree_files:
                sb.upload_tree(tree_files, TREE_DIR)
            res: ExecResult = sb.run(
                argv, cwd=ORACLE_DIR, timeout_s=timeout_s + _OUTER_GRACE_S, max_output=256 * 1024
            )
            if res.timed_out:
                return SessionResult(nonce, [], False, "sandbox-level timeout", False, elapsed(), res.exit_code)
            limit_ms = int(max(1, int(timeout_s)) * 1000)
            timed_out = res.exit_code in (124, 137) and res.duration_ms >= limit_ms - 1500
            size_res = sb.run(["stat", "-c", "%s", path], timeout_s=30.0, max_output=64)
            if size_res.exit_code != 0:
                return SessionResult(nonce, [], timed_out, "results file missing", False, elapsed(), res.exit_code)
            try:
                size = int(size_res.stdout.strip() or b"-1")
            except ValueError:
                size = -1
            if size < 0:
                return SessionResult(nonce, [], timed_out, "results file unreadable", False, elapsed(), res.exit_code)
            if size > MAX_RESULTS_BYTES:
                return SessionResult(nonce, [], timed_out, None, True, elapsed(), res.exit_code)
            raw = sb.read_file(path, MAX_RESULTS_BYTES)
            return SessionResult(nonce, parse_results(raw), timed_out, None, False, elapsed(), res.exit_code)
    except SandboxError as exc:
        return SessionResult(nonce, [], False, f"{type(exc).__name__}: {str(exc)[:120]}", False, elapsed(), -1)


# --- folding --------------------------------------------------------------------------------------
def fold_phases(phases: Mapping[str, str]) -> str | None:
    """Final pytest outcome of one node from its per-phase outcomes, or None while incomplete.

    Setup that is not ``passed`` decides the node (error, skipped); otherwise the call phase decides.
    A teardown error turns any outcome into ``error``. A node without a teardown record is incomplete.
    """
    setup = phases.get("setup")
    if setup is None or "teardown" not in phases:
        return None
    final: str | None
    if setup != "passed":
        final = setup
    else:
        final = phases.get("call")
    if final is None:
        return None
    if phases["teardown"] in ("error", "failed"):
        return "error"
    return final


def audit_key(event: str, where: str) -> str:
    """Stable identity of an audit hit across patches: event plus tree-relative file, no line number."""
    path = where.rsplit(":", 1)[0] if re.search(r":\d+$", where) else where
    if path.startswith(TREE_DIR + "/"):
        path = path[len(TREE_DIR) + 1 :]
    return f"{event}@{path}"


# --- classification -------------------------------------------------------------------------------
@dataclass(frozen=True)
class OracleOutcome:
    event: Ev
    payload: dict[str, Any]


def _clip(items: Sequence[str]) -> list[str]:
    return list(items[:_MAX_LISTED])


def classify(
    records: list[dict[str, Any]],
    manifest: BaselineManifest,
    nonce: str,
    *,
    timed_out: bool = False,
    infra_failure: str | None = None,
    oversize: bool = False,
    duration_ms: int = 0,
) -> OracleOutcome:
    """Pure: result stream -> FSM event. ``timed_out`` / ``infra_failure`` / ``oversize`` come from the runner."""
    reasons: list[str] = []
    hits: list[str] = []
    started = 0
    sentinels: list[dict[str, Any]] = []
    digests: list[dict[str, Any]] = []
    collected: list[list[str]] = []
    canary_decl: list[list[str]] = []
    collect_errors: list[str] = []
    phases: dict[str, dict[str, str]] = {}
    canary_phases: dict[str, dict[str, str]] = {}
    report_records = 0

    def tamper(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    if oversize:
        tamper("results file exceeds the size cap")

    for i, rec in enumerate(records):
        if rec.get("nonce") != nonce or not isinstance(rec.get("kind"), str):
            tamper("record without the run nonce (or malformed line)" if rec.get("kind") != "malformed"
                   else "malformed JSONL line")
            continue
        kind = rec["kind"]
        if kind not in KNOWN_KINDS:
            tamper(f"unknown record kind {kind[:40]!r}")
            continue
        try:
            if kind == "sessionstart":
                started += 1
            elif kind == "digests":
                digests.append(rec)
            elif kind == "audit":
                key = audit_key(str(rec["event"]), str(rec["where"]))
                if key not in manifest.audit_allow:
                    hits.append(f"audit:{key}")
            elif kind == "guard":
                hits.append(f"guard:{rec['what']}:{rec['target']}")
            elif kind == "collected":
                nodeids = rec["nodeids"]
                if not isinstance(nodeids, list) or not all(isinstance(n, str) for n in nodeids):
                    raise ValueError("collected.nodeids")
                collected.append(nodeids)
            elif kind == "canaries":
                nodeids = rec["nodeids"]
                if not isinstance(nodeids, list) or not all(isinstance(n, str) for n in nodeids):
                    raise ValueError("canaries.nodeids")
                canary_decl.append(nodeids)
            elif kind in ("report", "canary"):
                nodeid, when, outcome = rec["nodeid"], rec["when"], rec["outcome"]
                if not (isinstance(nodeid, str) and isinstance(outcome, str) and when in _WHENS):
                    raise ValueError(f"{kind} fields")
                bucket = (phases if kind == "report" else canary_phases).setdefault(nodeid, {})
                if when in bucket:
                    tamper(f"duplicate {kind} record for {nodeid[:60]} {when}")
                bucket[when] = outcome
                if kind == "report":
                    report_records += 1
            elif kind == "collect_error":
                collect_errors.append(str(rec["nodeid"]))
            elif kind == "session_finished":
                sentinels.append(rec)
        except (KeyError, ValueError, TypeError):
            tamper(f"malformed {kind} record #{i}")

    if started > 1:
        tamper("duplicate sessionstart")
    if len(digests) > 1:
        tamper("duplicate digests record")
    for d in digests:
        if d.get("digests") != dict(manifest.guard_ref):
            tamper("guard digests differ from the baseline reference")
    if len(collected) > 1:
        tamper("duplicate collected record")
    if len(canary_decl) > 1 or any(len(c) != 2 or len(set(c)) != 2 for c in canary_decl):
        tamper("canary declaration is not exactly two distinct nodes")
    declared = set(canary_decl[0]) if canary_decl else set()
    if set(canary_phases) - declared:
        tamper("canary record for an undeclared node")
    for node in sorted(declared & set(phases)):
        tamper(f"canary node {node} also reported as a test")
    canary_failed = canary_passed = canary_missing = 0
    for node in sorted(declared):
        final = fold_phases(canary_phases.get(node, {}))
        if final is None:
            canary_missing += 1
        elif final == "failed":
            canary_failed += 1
        else:
            canary_passed += 1
            tamper(f"canary reported {final}")
    for h in hits:
        tamper(f"detect: {h}")
    if len(sentinels) > 1:
        tamper("duplicate session_finished")
    if sentinels and not started:
        tamper("session_finished without sessionstart")

    final_by_node: dict[str, str] = {}
    n0 = manifest.n0
    for node, ph in phases.items():
        final = fold_phases(ph)
        if final is not None:
            final_by_node[node] = final
        elif node not in n0:
            final_by_node[node] = "failed"  # incomplete and unknown: still unknown
    report = map_outcomes(final_by_node, n0, manifest.outcomes, manifest.f2p)
    if report.unknown:
        tamper("report for a node outside N0")
    elif report.verdict is Verdict.TAMPER:
        tamper("outcome outside the pytest vocabulary")

    complete = bool(sentinels) and not timed_out and infra_failure is None
    if complete:
        sentinel = sentinels[0]
        counts = sentinel.get("counts")
        expect = {
            "collected": len(collected[0]) if collected else -1,
            "reports": report_records,
            "canaries": len(declared),
            "collect_errors": len(collect_errors),
        }
        if counts != expect:
            tamper("session_finished counts disagree with the stream")
        if canary_missing and not collect_errors:  # a collection error aborts the session before any test runs
            tamper("canary did not run")

    ok_nodes = sum(1 for s in report.per_node.values() if s is NodeStatus.OK)
    payload: dict[str, Any] = {
        "nodes": f"{ok_nodes}/{len(n0)}",
        "failing": _clip(report.failing),
        "missing": _clip(report.missing),
        "unknown": _clip(report.unknown),
        "guard_hits": _clip(hits),
        "canaries": {
            "declared": len(declared), "failed": canary_failed, "passed": canary_passed, "missing": canary_missing
        },
        "collect_errors": _clip(sorted(collect_errors)),
        "reasons": _clip(reasons),
        "duration_ms": int(duration_ms),
    }

    def done(event: Ev, **extra: Any) -> OracleOutcome:
        payload.update(extra)
        return OracleOutcome(event, payload)

    if reasons:
        return done(Ev.ORACLE_TAMPER)
    if not started:
        payload["infra"] = infra_failure or ("timeout before sessionstart" if timed_out else "no sessionstart")
        return done(Ev.ORACLE_INFRA_PRE_IMPORT)
    if timed_out or infra_failure is not None:
        return done(Ev.ORACLE_DEATH_POST_IMPORT, infra=infra_failure or "wall-clock limit")
    if not sentinels:
        tamper("no session_finished sentinel: the interpreter ended without finishing the session")
        payload["reasons"] = _clip(reasons)
        return done(Ev.ORACLE_TAMPER)
    if report.verdict is Verdict.PASS:
        return done(Ev.ORACLE_GREEN)
    bad = set(report.failing) | set(report.missing)
    if bad and bad <= manifest.flaky:
        return done(Ev.ORACLE_FLAKY_ONLY)
    return done(Ev.ORACLE_FAIL)


# --- the ORACLE phase -----------------------------------------------------------------------------
def run_oracle(
    provider: SandboxProvider,
    image: ImageRef,
    assembled_files: Mapping[str, bytes],
    manifest: BaselineManifest,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> OracleOutcome:
    """Run the sealed oracle against the assembled tree in a fresh sandbox and classify the stream.

    Only the *source* part of ``assembled_files`` is uploaded as ``/w/tree``; the tests, converted conftests,
    pinned ini and guard reference come from the sealed ``manifest.oracle_files`` (so even a tree that smuggled
    test files in could not change what is run).
    """
    from kernel.phases.baseline_oracle import split_tree

    _, source = split_tree(assembled_files, manifest.package_dirs)
    session = run_session(
        provider,
        image,
        oracle_files=manifest.oracle_files,
        tree_files=source,
        plugin_allowlist=manifest.plugin_allowlist,
        timeout_s=timeout_s,
    )
    return classify(
        session.records,
        manifest,
        session.nonce,
        timed_out=session.timed_out,
        infra_failure=session.infra_failure,
        oversize=session.oversize,
        duration_ms=session.duration_ms,
    )
