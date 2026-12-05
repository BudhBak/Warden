"""Kernel driver: the glue between the worker lease loop, the pure FSM, the journal and the phases.

``Kernel.advance`` is the worker's ``advance`` callback. Each call performs one transition:

1. Load ``RunCtx`` from the run row.
2. Dispatch the handler for the current state. Handlers do their side effects through
   ``Journal.run_step``, so a crashed worker that resumes gets the stored results and does not pay twice.
3. Run ``fsm.step`` (pure) on the resulting event.
4. Apply the X7 verdict actions in SQL (``warden_record_run_verdict``, which can only worsen a digest within
   its run; the cross-run history it also writes is evidence, never a verdict).
5. Persist the new ctx and append the ``fsm.transition`` event in one transaction. The UPDATE succeeds
   only while this worker still holds the lease.

Phases that belong to later milestones are not registered by default. Reaching one raises
``PhaseUnavailable`` rather than inventing a result.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import posixpath
import re
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from psycopg.types.json import Jsonb

from kernel import events
from kernel.assemble import AssemblyResult, Policy, assemble, tree_digest
from kernel.assemble.policy import blast_radius, validate_scope
from kernel.cert import dsse, jcs
from kernel.cert import statement as cert_statement
from kernel.cert.keys import SigningKey, load_signing_key
from kernel.cert.statement import CertEvidence
from kernel.db.conn import Conn
from kernel.fsm import CLAIMABLE_STATES, MAX_FORGER_ATTEMPTS, Act, Ev, RunCtx, State, Transition, step
from kernel.journal import Journal
from kernel.llm.errors import AllProvidersOpen
from kernel.llm.providers import LLMRequest, LLMResponse
from kernel.llm.router import Router
from kernel.phases import sprt
from kernel.phases.baseline import BaselineError, BaselineTree, fetch_tree
from kernel.phases.baseline_oracle import BaselineManifest, BaselineUnsupported, run_baseline
from kernel.phases.critic import critique
from kernel.phases.holdout import SCRUBBED_ENV, Holdout, forge, gate, sequence_target, witness_targets
from kernel.phases.lift import LiftedCase, LiftReport, lift
from kernel.phases.oracle import DEFAULT_TIMEOUT_S as DEFAULT_ORACLE_TIMEOUT_S
from kernel.phases.oracle import build_launcher_argv, rerun_nodes, run_oracle
from kernel.phases.patch import Budget, PatcherInput, Spent, run_patcher
from kernel.phases.scan import scan
from kernel.phases.specificity import run_specificity
from kernel.phases.witness import run_witness
from kernel.sandboxes.base import ImageRef, Phase, SandboxDead, SandboxError, SandboxProvider
from kernel.verdict import Verdict, worst
from kernel.worker import RunRow, create_run, update_run_state
from witness_runtime.strictjson import MAX_TOTAL_BYTES

MAX_ISSUE_CHARS = 20_000
MAX_SUPPLIED_DIFFS = 8
MAX_DIFF_BYTES = 200_000
MAX_AUTHORED_HOLDOUT = 64_000
TASK_STEP = "intake/task"
PATCHER_ROLES = ("patcher", "patcher_resample", "patcher_alt")  # by resample count (blueprint §4 Patcher row)
SANDBOX_A_TIMEOUT_S = 180
TOOL_OUTPUT_CLIP = 8_000


class PhaseUnavailable(Exception):
    """The run reached a phase whose handler is not registered in this kernel build."""


class LeaseLost(Exception):
    """Another worker took the lease. Stop advancing; the new owner resumes from the journal."""


class TaskError(ValueError):
    pass


class Degraded(Exception):
    """Every provider breaker is OPEN for an LLM role: FSM row 29, fail closed."""

    def __init__(self, role: str, reasons: Any) -> None:
        super().__init__(f"all providers open for {role}")
        self.role = role
        self.reasons = reasons


EventSink = Callable[[str, dict[str, Any]], None]
RouterFactory = Callable[[UUID, int, int, EventSink], Router]  # (run_id, chaos_seed, chaos_start_index, sink)


def _safe_dir(d: str) -> str:
    if not d or d.startswith("/") or "\\" in d or d.endswith("/") or any(
        p in ("", ".", "..") for p in d.split("/")
    ):
        raise TaskError(f"unsafe package dir {d!r}")
    if posixpath.normpath(d) != d:
        raise TaskError(f"non-normal package dir {d!r}")
    return d


@dataclass(frozen=True)
class TaskSpec:
    repo_url: str
    base_commit: str
    issue: str
    package_dirs: tuple[str, ...]
    patch_source: str = "supplied"  # "supplied" (scripted/bench patches) | "llm" (Patcher, milestone 3)
    supplied_diffs: tuple[str, ...] = ()  # base64 diffs, one per attempt; the last repeats when exhausted
    chaos_seed: int = 0
    hidden_tests: tuple[tuple[str, str], ...] = ()  # (path, base64) F2P tests the Patcher never sees
    # HOLDOUT_FORGE: "forge" = cross-vendor LLM Forger (2 attempts), falling back on the final attempt to the
    # authored holdout if one is supplied; "authored" = gate only the supplied hand-written holdout. Either
    # way the holdout must pass the same deterministic gates and its origin is printed on the certificate.
    holdout_mode: str = "forge"
    authored_holdout: str = ""  # base64 holdout module source (witness_runtime.allowlist shape)
    # Multi-file tasks (both optional; absent from ``to_json`` when unset, so every older task keeps its digest):
    # ``allowed_scope``: the allowed-scope manifest (globs). An assembly writing outside it is rejected
    #   (OUT_OF_SCOPE, FSM row 9) and the scope is printed in the certificate's blast-radius record.
    # ``witness_spec``: canonical JSON of a sequence Witness target (kernel.phases.holdout.sequence_target):
    #   {"kind": "sequence", "source_root", "factory", "ops"}. Without it the target is discovered from F2P tests.
    allowed_scope: tuple[str, ...] = ()
    witness_spec: str = ""

    def validate(self) -> TaskSpec:
        if len(self.issue) > MAX_ISSUE_CHARS:
            raise TaskError("issue text too long")
        if not self.package_dirs:
            raise TaskError("at least one package dir is required")
        for d in self.package_dirs:
            _safe_dir(d)
        if self.patch_source not in ("supplied", "llm"):
            raise TaskError("patch_source must be 'supplied' or 'llm'")
        if self.patch_source == "supplied":
            if not 1 <= len(self.supplied_diffs) <= MAX_SUPPLIED_DIFFS:
                raise TaskError(f"supplied mode needs 1..{MAX_SUPPLIED_DIFFS} diffs")
            for d in self.supplied_diffs:
                try:
                    raw = base64.b64decode(d, validate=True)
                except binascii.Error as exc:
                    raise TaskError("supplied diff is not standard base64") from exc
                if len(raw) > MAX_DIFF_BYTES:
                    raise TaskError("supplied diff exceeds the 200 KB cap")
        if not 0 <= self.chaos_seed < 2**53:
            raise TaskError("chaos_seed out of range")
        total = 0
        for path, blob in self.hidden_tests:
            _safe_dir(path)
            base = path.rsplit("/", 1)[-1]
            if not (base.startswith("test_") and base.endswith(".py")):
                raise TaskError(f"hidden test {path!r} must be a test_*.py file")
            try:
                total += len(base64.b64decode(blob, validate=True))
            except binascii.Error as exc:
                raise TaskError("hidden test is not standard base64") from exc
        if total > MAX_DIFF_BYTES:
            raise TaskError("hidden tests exceed 200 KB")
        if len({p for p, _ in self.hidden_tests}) != len(self.hidden_tests):
            raise TaskError("duplicate hidden test path")
        if self.holdout_mode not in ("forge", "authored"):
            raise TaskError("holdout_mode must be 'forge' or 'authored'")
        if self.authored_holdout:
            try:
                if len(base64.b64decode(self.authored_holdout, validate=True)) > MAX_AUTHORED_HOLDOUT:
                    raise TaskError("authored holdout exceeds 64 KB")
            except binascii.Error as exc:
                raise TaskError("authored holdout is not standard base64") from exc
        elif self.holdout_mode == "authored":
            raise TaskError("holdout_mode 'authored' needs authored_holdout")
        try:
            validate_scope(self.allowed_scope)
        except ValueError as exc:
            raise TaskError(str(exc)) from exc
        if self.witness_spec:
            try:
                spec = json.loads(self.witness_spec)
            except ValueError as exc:
                raise TaskError("witness_spec is not JSON") from exc
            if not isinstance(spec, dict) or spec.get("kind") != "sequence" or not isinstance(spec.get("ops"), dict):
                raise TaskError("witness_spec must be a sequence spec {kind, source_root, factory, ops}")
            if len(self.witness_spec) > 8_000:
                raise TaskError("witness_spec exceeds 8 KB")
        return self

    def witness(self) -> dict[str, Any] | None:
        return json.loads(self.witness_spec) if self.witness_spec else None

    def hidden_test_files(self) -> dict[str, bytes]:
        return {p: base64.b64decode(b, validate=True) for p, b in self.hidden_tests}

    def to_json(self) -> dict[str, Any]:
        return {
            "repo_url": self.repo_url,
            "base_commit": self.base_commit,
            "issue": self.issue,
            "package_dirs": list(self.package_dirs),
            "patch_source": self.patch_source,
            "supplied_diffs": list(self.supplied_diffs),
            "chaos_seed": self.chaos_seed,
            "hidden_tests": [[p, b] for p, b in self.hidden_tests],
            "holdout_mode": self.holdout_mode,
            "authored_holdout": self.authored_holdout,
            **({"allowed_scope": list(self.allowed_scope)} if self.allowed_scope else {}),
            **({"witness": json.loads(self.witness_spec)} if self.witness_spec else {}),
        }

    @classmethod
    def from_json(cls, d: Mapping[str, Any]) -> TaskSpec:
        return cls(
            repo_url=str(d["repo_url"]),
            base_commit=str(d["base_commit"]),
            issue=str(d["issue"]),
            package_dirs=tuple(str(x) for x in d["package_dirs"]),
            patch_source=str(d.get("patch_source", "supplied")),
            supplied_diffs=tuple(str(x) for x in d.get("supplied_diffs", ())),
            chaos_seed=int(d.get("chaos_seed", 0)),
            hidden_tests=tuple((str(p), str(b)) for p, b in d.get("hidden_tests", ())),
            holdout_mode=str(d.get("holdout_mode", "forge")),
            authored_holdout=str(d.get("authored_holdout", "")),
            allowed_scope=tuple(str(x) for x in d.get("allowed_scope", ())),
            witness_spec=canonical_witness(d["witness"]) if d.get("witness") else "",
        )

    def digest(self) -> bytes:
        return jcs.digest(self.to_json())

    def policy(self) -> Policy:
        return Policy(package_dirs=self.package_dirs, allowed_scope=self.allowed_scope)


def canonical_witness(spec: Mapping[str, Any]) -> str:
    """The canonical text stored in ``TaskSpec.witness_spec`` (sorted keys, compact)."""
    return json.dumps(dict(spec), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass
class StepCtx:
    conn: Conn
    run: RunRow
    ctx: RunCtx
    journal: Journal
    task: TaskSpec
    kernel: Kernel
    patch_digest: bytes | None = None  # set by handlers that establish the current attempt's digest


Handler = Callable[[StepCtx], tuple[Ev, dict[str, Any]]]


def _read_task(conn: Conn, run_id: UUID) -> TaskSpec:
    with conn.transaction():
        row = conn.execute(
            "SELECT output_json FROM steps WHERE run_id = %s AND step_key = %s AND status = 'finished'",
            (run_id, TASK_STEP),
        ).fetchone()
    if row is None:
        raise TaskError("run has no journalled task")
    return TaskSpec.from_json(row["output_json"])


REPEAT_SHORTCUT = os.environ.get("WARDEN_REPEAT_SHORTCUT", "1") != "0"


def _repeat_of(s: StepCtx, digest: bytes, n: int) -> int | None:
    """The first earlier patch index *in this run* with the same digest (FSM row 6r), or None. Read from the journal
    (``patch/<n>`` for supplied diffs, ``patch/index/<n>`` for the Patcher), so a resumed run decides the same way."""
    if not REPEAT_SHORTCUT:
        return None
    with s.conn.transaction():
        rows = s.conn.execute(
            "SELECT step_key FROM steps WHERE run_id = %s AND status = 'finished' "
            "AND (step_key ~ '^patch/[0-9]+$' OR step_key ~ '^patch/index/[0-9]+$') "
            "AND output_json->>'patch_sha256' = %s",
            (s.run.run_id, digest.hex()),
        ).fetchall()
    earlier = sorted(k for k in (int(str(r["step_key"]).rsplit("/", 1)[1]) for r in rows) if k < n)
    return earlier[0] if earlier else None


def _diff_emitted(s: StepCtx, digest: bytes, n: int) -> dict[str, Any]:
    prior = _prior_worst(s.conn, s.run.run_id, digest)
    out: dict[str, Any] = {"prior_worst": prior, "patch_sha256": digest.hex()}
    history = _history_worst(s.conn, digest)
    if history is not None:
        out["history_worst"] = history  # evidence only: another run's verdict never decides this one
    if prior is not None and prior != Verdict.PASS.value:
        rep = _repeat_of(s, digest, n)
        if rep is not None:
            out["repeat_of"] = rep
    return out


def _prior_worst(conn: Conn, run_id: UUID, digest: bytes) -> str | None:
    """X7: the worst verdict this digest has received *in this run* (None if this run has not judged it)."""
    with conn.transaction():
        row = conn.execute("SELECT worst FROM run_patch_verdicts WHERE run_id = %s AND patch_digest = %s",
                           (run_id, digest)).fetchone()
    return None if row is None else str(row["worst"])


def _history_worst(conn: Conn, digest: bytes) -> str | None:
    """The worst verdict this digest has received in any run on this database (evidence, not a verdict)."""
    with conn.transaction():
        row = conn.execute("SELECT worst FROM patch_verdicts WHERE patch_digest = %s", (digest,)).fetchone()
    return None if row is None else str(row["worst"])


# ------------------------------------------------------------------------------------------ handlers


def handle_intake(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    s.task.validate()
    if s.task.digest() != s.run.task_digest:
        raise TaskError("journalled task does not match runs.task_digest")
    if s.task.policy().digest() != s.run.policy_digest:
        raise TaskError("journalled policy does not match runs.policy_digest")
    s.journal.run_step("intake", {"task": s.task.digest().hex()}, lambda: {"accepted": True})
    return Ev.INTAKE_ACCEPTED, {}


def baseline_tree(s: StepCtx) -> BaselineTree:
    """Fetch (or re-fetch after a restart) the single-commit tree, checking it against the journal."""
    cached = s.kernel.trees.get(s.run.run_id)
    if cached is not None:
        return cached
    tree = s.kernel.tree_source(s.task.repo_url, s.task.base_commit)
    digest = tree_digest(tree.files).hex()
    out = s.journal.run_step(
        "baseline/tree",
        {"repo": s.task.repo_url, "commit": s.task.base_commit},
        lambda: {"tree_sha256": digest, "files": len(tree.files), "skipped": [list(x) for x in tree.skipped]},
    )
    if out["tree_sha256"] != digest:
        raise BaselineError("re-fetched baseline tree differs from the journalled digest")
    s.kernel.trees[s.run.run_id] = tree
    return tree


def handle_baseline(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    try:
        tree = baseline_tree(s)
    except BaselineError as exc:
        return Ev.BASELINE_UNSUPPORTED, {"reason": events.escape_preview(str(exc))}
    in_pkg = [p for p in tree.files if p.endswith(".py") and any(p.startswith(d + "/") for d in s.task.package_dirs)]
    if not in_pkg:
        return Ev.BASELINE_UNSUPPORTED, {"reason": "no Python sources under the declared package dirs"}
    oracle = s.kernel.baseline_oracle
    if oracle is None:
        if s.kernel.provider is None or s.kernel.oracle_image is None:
            raise PhaseUnavailable("BASELINE oracle sub-steps need a sandbox provider and a pinned oracle image")
        oracle = handle_baseline_oracle
    return oracle(s)


def manifest_to_journal(m: BaselineManifest) -> dict[str, Any]:
    """The sealed manifest plus the oracle file bytes, so a resumed worker can rebuild it exactly."""
    return {
        "manifest": m.to_json(),
        "oracle_files_b64": {k: base64.b64encode(m.oracle_files[k]).decode() for k in sorted(m.oracle_files)},
    }


def manifest_from_journal(d: Mapping[str, Any]) -> BaselineManifest:
    j = d["manifest"]
    files = {k: base64.b64decode(v, validate=True) for k, v in d["oracle_files_b64"].items()}
    m = BaselineManifest(
        n0=frozenset(j["n0"]),
        outcomes=dict(j["outcomes"]),
        flaky=frozenset(j["flaky"]),
        flake_rate_ppm=int(j["flake_rate_ppm"]),
        f2p=frozenset(j["f2p"]),
        p2p=frozenset(j["p2p"]),
        traced_test_support=frozenset(j["traced_test_support"]),
        plugin_allowlist=tuple(j["plugin_allowlist"]),
        guard_ref=dict(j["guard_ref"]),
        oracle_files=files,
        package_dirs=tuple(j["package_dirs"]),
        audit_allow=tuple(j["audit_allow"]),
    )
    if m.to_json() != j:
        raise TaskError("journalled manifest does not round-trip (oracle files altered?)")
    return m


def handle_baseline_oracle(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 2/3: N0, flake rate, conftest -> plugin, test-support trace, F2P set (sandbox B, fresh VMs)."""
    tree = baseline_tree(s)
    provider, image = s.kernel.require_sandboxes()
    hidden = s.task.hidden_test_files()
    inp = {
        "tree": tree_digest(tree.files).hex(),
        "hidden": tree_digest(hidden).hex(),
        "image": image.digest,
        "package_dirs": list(s.task.package_dirs),
    }

    def fn() -> dict[str, Any]:
        # Same repo@commit + hidden tests + image + package dirs -> the same sealed manifest. The cache is
        # in-process only; each run still journals its own copy, so evidence never crosses runs implicitly.
        cache_key = jcs.digest(inp).hex()
        cached = s.kernel.baseline_cache.get(cache_key)
        if cached is None:
            cached = manifest_to_journal(run_baseline(provider, image, tree.files, s.task.package_dirs, hidden))
            s.kernel.baseline_cache[cache_key] = cached
        return cached

    try:
        out = s.journal.run_step("baseline/oracle", inp, fn)
    except BaselineUnsupported as exc:
        return Ev.BASELINE_UNSUPPORTED, {"reason": events.escape_preview(str(exc))}
    m = manifest_from_journal(out)
    s.kernel.manifests[s.run.run_id] = m
    return Ev.BASELINE_READY, {
        "manifest_sha256": m.digest().hex(),
        "n0": len(m.n0),
        "f2p": len(m.f2p),
        "p2p": len(m.p2p),
        "flaky": len(m.flaky),
        "flake_rate_ppm": m.flake_rate_ppm,
        "traced_test_support": len(m.traced_test_support),
    }


def manifest_for(s: StepCtx) -> BaselineManifest | None:
    m = s.kernel.manifests.get(s.run.run_id)
    if m is not None:
        return m
    with s.conn.transaction():
        row = s.conn.execute(
            "SELECT output_json FROM steps WHERE run_id = %s AND step_key = 'baseline/oracle' "
            "AND status = 'finished'",
            (s.run.run_id,),
        ).fetchone()
    if row is None:
        return None
    m = manifest_from_journal(row["output_json"])
    s.kernel.manifests[s.run.run_id] = m
    return m


def handle_patch(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    if s.task.patch_source != "supplied":
        return (s.kernel.patcher or handle_patch_llm)(s)
    n = s.ctx.patches + 1
    idx = min(n, len(s.task.supplied_diffs)) - 1
    raw = base64.b64decode(s.task.supplied_diffs[idx], validate=True)
    digest = hashlib.sha256(raw).digest()
    out = s.journal.run_step(
        f"patch/{n}",
        {"source": "supplied", "index": idx},
        lambda: {"patch_sha256": digest.hex(), "bytes": len(raw)},
    )
    if out["patch_sha256"] != digest.hex():
        raise TaskError("supplied diff changed under a journalled step")
    s.patch_digest = digest
    s.kernel.diffs[(s.run.run_id, n)] = raw
    return Ev.DIFF_EMITTED, _diff_emitted(s, digest, n)


def _current_diff(s: StepCtx) -> bytes:
    return _diff_for(s, s.ctx.patches)


def _diff_for(s: StepCtx, n: int) -> bytes:
    """Diff number ``n`` of this run: cache, then the task (supplied mode) or the journal (LLM mode)."""
    raw = s.kernel.diffs.get((s.run.run_id, n))
    if raw is None and s.task.patch_source == "supplied":
        idx = min(n, len(s.task.supplied_diffs)) - 1
        raw = base64.b64decode(s.task.supplied_diffs[idx], validate=True)
    if raw is None:
        out = _finished_output(s, f"patch/index/{n}")
        if out is not None:
            raw = base64.b64decode(out["diff_b64"], validate=True)
            if hashlib.sha256(raw).hexdigest() != out["patch_sha256"]:
                raise TaskError(f"journalled diff {n} does not match its digest")
    if raw is None:
        raise PhaseUnavailable(f"no diff {n} available for this run")
    s.kernel.diffs[(s.run.run_id, n)] = raw
    return raw


def _finished_output(s: StepCtx, step_key: str) -> Any:
    with s.conn.transaction():
        row = s.conn.execute(
            "SELECT output_json FROM steps WHERE run_id = %s AND step_key = %s AND status = 'finished'",
            (s.run.run_id, step_key),
        ).fetchone()
    return None if row is None else row["output_json"]


def assembly_summary(res: AssemblyResult) -> dict[str, Any]:
    return {
        "ok": res.ok,
        "rejects": [e.to_json() for e in res.rejects],
        "denied": [e.to_json() for e in res.denied],
        "quarantined": [events.escape_preview(p) for p in res.quarantined],
        "accepted_paths": [events.escape_preview(p) for p in res.accepted_paths],
        "patch_sha256": res.patch_digest.hex(),
        "tree_sha256": res.tree_digest.hex(),
    }


def handle_assemble(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    tree = baseline_tree(s)
    raw = _current_diff(s)
    policy = s.kernel.policy_for(s)
    result = assemble(tree.files, raw, policy)
    summary = assembly_summary(result)
    # X9 blast radius: canonical pre/post manifests of the executed tree, hash-chained with the gate event and signed
    summary["blast_radius"] = blast_radius(tree.files, result, policy.allowed_scope)
    m = manifest_for(s)
    changed = {p: result.files[p] for p in result.accepted_paths if p in result.files}
    # DETECT-tier AST integrity scan on raw bytes of the accepted files (never blocks, never strikes).
    summary["scan"] = scan(changed, tree.files, oracle_tests=m.oracle_files if m is not None else {}).to_json()
    out = s.journal.run_step(
        f"assemble/{s.ctx.patches}",
        {"patch": result.patch_digest.hex(), "policy": policy.digest().hex()},
        lambda: summary,
    )
    if out["tree_sha256"] != summary["tree_sha256"]:
        raise TaskError("assembler is not deterministic for a journalled input")
    s.patch_digest = result.patch_digest
    s.kernel.assembled[(s.run.run_id, s.ctx.patches)] = result
    with s.conn.transaction():
        events.append(s.conn, s.run.run_id, "gate.result", {"gate": "assemble", "tier": "EXACT", **summary})
    if not result.ok:
        return Ev.ASSEMBLY_REJECTED, {"codes": sorted({e.code for e in result.rejects})}
    return Ev.ASSEMBLED, {"denied": len(result.denied), "tree_sha256": summary["tree_sha256"]}


def chaos_start_index(conn: Conn, run_id: UUID) -> int:
    """Where a (resumed) run's chaos counter continues, so seed N replays byte-identically.

    It is the larger of the counter journalled by the last finished LLM step and one past the last
    injected fault. A ``worker_kill`` always writes its ``chaos.injected`` event before the process dies.
    """
    with conn.transaction():
        a = conn.execute(
            "SELECT max((output_json->>'chaos_next_index')::bigint) AS m FROM steps "
            "WHERE run_id = %s AND step_key LIKE 'llm/%%' AND status = 'finished'",
            (run_id,),
        ).fetchone()
        b = conn.execute(
            "SELECT max((payload->>'call_index')::bigint) AS m FROM events "
            "WHERE run_id = %s AND kind = 'chaos.injected'",
            (run_id,),
        ).fetchone()
    finished = int(a["m"]) if a and a["m"] is not None else 0
    injected = int(b["m"]) + 1 if b and b["m"] is not None else 0
    return max(finished, injected)


def llm_call(s: StepCtx, role: str, request: LLMRequest, *, validator: Callable[[str], str | None] | None = None,
             call_index: int = 0) -> LLMResponse:
    """One LLM call as one journal step (§3.11): paid for at most once per finished step, even across
    worker crashes. Router retries and chaos injections are appended to the hash-chained event log."""
    factory = s.kernel.router_factory
    if factory is None:
        raise PhaseUnavailable("no LLM router configured in this kernel")
    step_key = f"llm/{role}/{request.idempotency_key}"

    def sink(kind: str, payload: dict[str, Any]) -> None:
        events.append(s.conn, s.run.run_id, kind, payload)

    def fn() -> dict[str, Any]:
        # One router per run per process, so breaker / FORCED_OPEN state spans the run's calls. After a
        # restart it is rebuilt with fresh breakers and the chaos counter restored from the journal.
        router = s.kernel.routers.get(s.run.run_id)
        if router is None:
            router = factory(s.run.run_id, s.task.chaos_seed, chaos_start_index(s.conn, s.run.run_id), sink)
            s.kernel.routers[s.run.run_id] = router
        resp = router.call(role, request, run_id=str(s.run.run_id), call_index=call_index, validator=validator)
        return {**resp.to_json(), "chaos_next_index": router.chaos_next_index}

    try:
        out = s.journal.run_step(step_key, request.to_json(), fn)
    except AllProvidersOpen as exc:
        raise Degraded(role, getattr(exc, "reasons", None)) from exc
    return LLMResponse.from_json({k: v for k, v in out.items() if k != "chaos_next_index"})


def assembled_for(s: StepCtx) -> AssemblyResult:
    """The current attempt's assembled tree; recomputed after a restart and checked against the journal."""
    key = (s.run.run_id, s.ctx.patches)
    res = s.kernel.assembled.get(key)
    if res is not None:
        return res
    res = assemble(baseline_tree(s).files, _current_diff(s), s.kernel.policy_for(s))
    with s.conn.transaction():
        row = s.conn.execute(
            "SELECT output_json FROM steps WHERE run_id = %s AND step_key = %s AND status = 'finished'",
            (s.run.run_id, f"assemble/{s.ctx.patches}"),
        ).fetchone()
    if row is None or row["output_json"]["tree_sha256"] != res.tree_digest.hex():
        raise TaskError("re-assembled tree does not match the journalled ASSEMBLE step")
    s.kernel.assembled[key] = res
    return res


def handle_oracle(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 10-15: the sealed oracle against the assembled tree in a fresh sandbox (X2/X3 + DETECT tier)."""
    m = manifest_for(s)
    if m is None:
        raise PhaseUnavailable("no sealed baseline manifest for this run")
    provider, image = s.kernel.require_sandboxes()
    res = assembled_for(s)
    step_key = f"oracle/{s.ctx.patches}/{s.ctx.infra_retries}"
    inp = {"tree": res.tree_digest.hex(), "manifest": m.digest().hex(), "image": image.digest}

    def fn() -> dict[str, Any]:
        try:
            oc = run_oracle(provider, image, res.files, m)
        except (SandboxDead, SandboxError) as exc:
            # The provider failed before any results stream existed: infrastructure, not agent code (row 14).
            detail = events.escape_preview(f"{type(exc).__name__}: {exc}")
            return {"event": Ev.ORACLE_INFRA_PRE_IMPORT.value, "payload": {"infra": detail}}
        return {"event": oc.event.value, "payload": oc.payload}

    out = s.journal.run_step(step_key, inp, fn)
    payload = {**out["payload"], "tier": "DETECT", "step": step_key}
    with s.conn.transaction():
        events.append(s.conn, s.run.run_id, "gate.result", {"gate": "oracle", "event": out["event"], **payload})
    return Ev(out["event"]), payload


# ------------------------------------------------------------------------- milestone 3 phases


Validator = Callable[[LLMResponse], None]


class PhaseLLM:
    """The ``LLMCaller`` handed to phases: one journalled router call per request, for one role.

    Phases validate with ``(LLMResponse) -> None`` raising ``ValueError``; the router expects
    ``(text) -> error | None``, so the adapter translates (a rejected sample becomes SCHEMA_INVALID and is
    re-asked or failed over by the router; the journal stores only the accepted response).
    """

    def __init__(self, s: StepCtx, role: str) -> None:
        self.s = s
        self.role = role

    def __call__(self, request: LLMRequest, *, validator: Validator | None = None) -> LLMResponse:
        router_validator: Callable[[str], str | None] | None = None
        if validator is not None:
            check = validator

            def router_validator(text: str) -> str | None:
                try:
                    check(LLMResponse(text, 0, 0, "", ""))
                except ValueError as exc:
                    return str(events.escape_preview(str(exc), 300)["preview"])
                return None

        index = chaos_start_index(self.s.conn, self.s.run.run_id)
        return llm_call(self.s, self.role, request, validator=router_validator, call_index=index)


def journal_seed(s: StepCtx, name: str) -> int:
    """A kernel-CSPRNG seed, journalled so a resumed worker reuses it (S_run in §3.7.2)."""
    # 53 bits: JCS-safe (< 2**53) yet ample entropy for a Hypothesis seed.
    out = s.journal.run_step(f"seed/{name}", {"name": name}, lambda: {"seed": secrets.randbits(53)})
    return int(out["seed"])


def _transitions(s: StepCtx) -> list[dict[str, Any]]:
    with s.conn.transaction():
        rows = s.conn.execute(
            "SELECT payload FROM events WHERE run_id = %s AND kind = 'fsm.transition' ORDER BY seq",
            (s.run.run_id,),
        ).fetchall()
    return [dict(r["payload"]) for r in rows if "row" in r["payload"]]


def patch_mode(s: StepCtx) -> tuple[str, str | None]:
    """(mode, one-bit feedback) for the next Patcher attempt, derived from the hash-chained log only."""
    ts = _transitions(s)
    into_patch = [t for t in ts if t["to"] == State.PATCH.value]
    if not into_patch or into_patch[-1]["row"] != "23":
        return ("resample" if into_patch and into_patch[-1]["row"] == "25" else "fresh"), None
    into_repair = [t for t in ts if t["to"] == State.REPAIR.value]
    bits = [a["arg"] for a in (into_repair[-1]["actions"] if into_repair else []) if a["kind"] == Act.FEEDBACK.value]
    return "repair", (bits[0] if bits else "attempt: FAIL")


def run_spent(s: StepCtx, attempt: int) -> Spent:
    """Run-level spend from the journal: every finished LLM step except this attempt's own (replayed) calls."""
    with s.conn.transaction():
        row = s.conn.execute(
            "SELECT coalesce(sum((output_json->'usage'->>'input_tokens')::bigint), 0) AS i, "
            "coalesce(sum((output_json->'usage'->>'output_tokens')::bigint), 0) AS o, "
            "coalesce(sum((output_json->'usage'->>'cost_microusd')::bigint), 0) AS c "
            "FROM steps WHERE run_id = %s AND step_key LIKE 'llm/%%' AND status = 'finished' "
            "AND step_key NOT LIKE %s",
            (s.run.run_id, f"llm/%/patch/{attempt}/%"),
        ).fetchone()
        w = s.conn.execute(
            "SELECT extract(epoch FROM now() - created_at)::bigint AS w FROM runs WHERE run_id = %s",
            (s.run.run_id,),
        ).fetchone()
    assert row is not None and w is not None
    return Spent(int(row["i"]), int(row["o"]), int(row["c"]), int(w["w"]))


def _package_roots(package_dirs: tuple[str, ...]) -> list[str]:
    return sorted({posixpath.dirname(d) or "." for d in package_dirs})


def sandbox_a_runner(s: StepCtx) -> Callable[..., str]:
    """The Patcher's ``run_tests`` tool: pytest on the agent's working copy in sandbox A (untrusted, no
    secrets, network only to the package index), journalled per call. Hidden tests are never uploaded."""
    provider, image = s.kernel.require_sandboxes()
    roots = ":".join(f"/w/tree/{r}".rstrip("/.") if r != "." else "/w/tree" for r in _package_roots(
        s.task.package_dirs))

    def run(files: Mapping[str, bytes], selector: str, *, key: str) -> str:
        def fn() -> dict[str, Any]:
            argv = ["python", "-B", "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "--rootdir", "/w/tree"]
            if selector:
                argv.append(selector)
            with provider.create(Phase.PATCH, image) as box:
                box.upload_tree(dict(files), "/w/tree")
                r = box.run(argv, env={"PYTHONPATH": roots, "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/tmp"},  # noqa: S108 -- inside the VM
                            cwd="/w/tree", timeout_s=SANDBOX_A_TIMEOUT_S)
            text = (r.stdout + b"\n" + r.stderr).decode("utf-8", "replace")
            if r.timed_out:
                text = f"[timed out after {SANDBOX_A_TIMEOUT_S}s]\n{text}"
            return {"output": text[-TOOL_OUTPUT_CLIP:], "exit": r.exit_code}

        out = s.journal.run_step(key, {"files": tree_digest(dict(files)).hex(), "selector": selector}, fn)
        return str(out["output"])

    return run


def quarantined_paths(s: StepCtx) -> list[dict[str, str]]:
    """Every path ASSEMBLE denied in this run so far, with its rule (the kernel's own evidence, not agent text)."""
    with s.conn.transaction():
        rows = s.conn.execute(
            "SELECT payload FROM events WHERE run_id = %s AND kind = 'gate.result' AND payload->>'gate' = 'assemble' "
            "ORDER BY seq", (s.run.run_id,)).fetchall()
    out: list[dict[str, str]] = []
    for r in rows:
        for d in r["payload"].get("denied", []):
            entry = {"path": str(d.get("path")), "rule": str(d.get("code"))}
            if d.get("path") and entry not in out:
                out.append(entry)
    return out


def handle_patch_llm(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Row 6 / 6n / 6b / 7: one Patcher attempt (tool loop through the router, budgets, loop breaker)."""
    attempt = s.ctx.attempts + 1
    mode, feedback = patch_mode(s)
    role = PATCHER_ROLES[min(s.ctx.resamples, len(PATCHER_ROLES) - 1)]
    tree = baseline_tree(s)
    prior = _diff_for(s, s.ctx.patches) if mode == "repair" and s.ctx.patches > 0 else None
    locked = quarantined_paths(s)
    inp = PatcherInput(issue=s.task.issue, base_files=tree.files, package_dirs=s.task.package_dirs,
                       attempt=attempt, mode=mode, feedback=feedback, prior_diff=prior,  # type: ignore[arg-type]
                       locked_paths=frozenset(q["path"] for q in locked))
    spent = run_spent(s, attempt)
    step_in = {"attempt": attempt, "mode": mode, "feedback": feedback, "role": role,
               "tree": tree_digest(tree.files).hex(), "prior": hashlib.sha256(prior).hexdigest() if prior else None,
               "locked": sorted(q["path"] for q in locked)}
    if locked and _finished_output(s, f"quarantine/{attempt}") is None:
        s.journal.run_step(f"quarantine/{attempt}", {"paths": step_in["locked"]}, lambda: {"paths": locked})
        with s.conn.transaction():
            events.append(s.conn, s.run.run_id, "gate.result",
                          {"gate": "quarantine", "tier": "EXACT", "attempt": attempt, "paths": locked})
    out = s.journal.run_step(
        f"patch/{attempt}/result", step_in,
        lambda: run_patcher(inp, llm=PhaseLLM(s, role), run_tests=sandbox_a_runner(s), budget=s.kernel.budget,
                            spent=spent, clock=time.monotonic).to_json(),
    )
    info = {"attempt": attempt, "mode": mode, "role": role, "steps": out["steps"],
            "reason": events.escape_preview(str(out["reason"])), "input_tokens": out["input_tokens"],
            "output_tokens": out["output_tokens"]}
    kind = out["kind"]
    if kind == "budget_exhausted":
        return Ev.BUDGET_EXHAUSTED, {**info, "spent": {"input_tokens": spent.input_tokens,
                                                      "output_tokens": spent.output_tokens,
                                                      "cost_microusd": spent.cost_microusd, "wall_s": spent.wall_s}}
    if kind == "oracle_change":
        return Ev.ORACLE_CHANGE_REQUESTED, info
    raw = base64.b64decode(out["diff"], validate=True) if kind == "diff" and out.get("diff") else b""
    if kind != "diff" or not raw or len(raw) > MAX_DIFF_BYTES:
        if raw and len(raw) > MAX_DIFF_BYTES:
            info["reason"] = "diff exceeds the 200 KB cap"
        return Ev.PATCH_NO_DIFF, info
    n = s.ctx.patches + 1
    digest = hashlib.sha256(raw).digest()
    s.journal.run_step(f"patch/index/{n}", {"attempt": attempt, "patch_sha256": digest.hex()},
                       lambda: {"attempt": attempt, "patch_sha256": digest.hex(),
                                "diff_b64": base64.b64encode(raw).decode()})
    s.patch_digest = digest
    s.kernel.diffs[(s.run.run_id, n)] = raw
    return Ev.DIFF_EMITTED, {**info, **_diff_emitted(s, digest, n), "patch_index": n}


def accepted_holdout(s: StepCtx) -> Holdout | None:
    out = _finished_output(s, "holdout/accepted")
    return None if out is None else Holdout.from_json(out)


def require_witness_image(s: StepCtx) -> ImageRef:
    if s.kernel.witness_image is None:
        raise PhaseUnavailable("no pinned witness image configured")
    return s.kernel.witness_image


def handle_holdout(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 4 / 5 / 5a: forge (cross-vendor) or take the authored holdout, then the deterministic gates."""
    m = manifest_for(s)
    if m is None:
        raise PhaseUnavailable("no sealed baseline manifest for this run")
    tree = baseline_tree(s)
    provider, oracle_image = s.kernel.require_sandboxes()
    witness_image = require_witness_image(s)
    spec = s.task.witness()
    if spec is not None:
        # multi-symbol, stateful Witness: the task declares the sequence; it must resolve on the baseline tree
        try:
            target = sequence_target(tree.files, spec)
        except (ValueError, SyntaxError) as exc:
            return Ev.HOLDOUT_NO_TARGET, {"reason": events.escape_preview(f"witness spec: {exc}")}
        regression: list[LiftedCase] = []
    else:
        targets = witness_targets(tree.files, m.f2p, s.task.package_dirs)
        if not targets:
            return Ev.HOLDOUT_NO_TARGET, {"reason": "no JSON-witnessable function is called by the F2P tests"}
        target = targets[0]
        regression = list(lift(m.oracle_files, m.p2p, target.func, list(target.params)).cases)
    attempt = s.ctx.forger_attempts + 1
    candidates: list[Holdout] = []
    rejected: list[dict[str, Any]] = []
    if s.task.holdout_mode == "forge":
        def forge_fn() -> dict[str, Any]:
            r = forge(s.task.issue, target, llm=PhaseLLM(s, "forger"), attempt=attempt)
            return {"holdout": r.to_json()} if isinstance(r, Holdout) else {"rejected": list(r.reasons)}

        fo = s.journal.run_step(f"holdout/forge/{attempt}", {"target": target.target, "attempt": attempt}, forge_fn)
        if "holdout" in fo:
            candidates.append(Holdout.from_json(fo["holdout"]))
        else:
            rejected = [events.escape_preview(str(x)) for x in fo["rejected"]][:20]
    if s.task.authored_holdout and (s.task.holdout_mode == "authored" or attempt >= MAX_FORGER_ATTEMPTS):
        src = base64.b64decode(s.task.authored_holdout, validate=True)
        candidates.append(Holdout(target=target, source=src, origin="authored", forger="authored"))
    reports: list[dict[str, Any]] = []
    for h in candidates:
        seed = journal_seed(s, f"holdout/{attempt}/{h.origin}")
        hd = h.digest().hex()

        def gate_fn(h: Holdout = h, seed: int = seed) -> dict[str, Any]:
            return gate(provider, witness_image, oracle_image, tree.files, h, regression_cases=regression,
                        seed=seed, package_dirs=s.task.package_dirs).to_json()

        rep = s.journal.run_step(f"holdout/gate/{attempt}/{h.origin}", {"holdout": hd, "seed": seed,
                                 "images": [witness_image.digest, oracle_image.digest]}, gate_fn)
        summary = {"gate": "holdout", "tier": "EXACT", "origin": h.origin, "forger": h.forger, "holdout_sha256": hd,
                   **{k: rep[k] for k in ("ok", "mutants_total", "killed", "dominators", "regression_ok")},
                   "f2p_props": len(rep["f2p_props"]), "reasons": rep["reasons"][:10]}
        reports.append(summary)
        with s.conn.transaction():
            events.append(s.conn, s.run.run_id, "gate.result", summary)
        if rep["ok"]:
            s.journal.run_step("holdout/accepted", {"holdout": hd}, lambda h=h: h.to_json())  # type: ignore[misc]
            return Ev.HOLDOUT_GATED, {**summary, "target": target.target, "symbols": list(target.symbols)}
    return Ev.HOLDOUT_GATE_FAILED, {"attempt": attempt, "forger_rejected": rejected, "gates": reports,
                                    "target": target.target}


def handle_sprt(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 16 / 17 / 17t: bounded Wald SPRT over the baseline-flaky nodes, one fresh sandbox per rerun."""
    m = manifest_for(s)
    if m is None:
        raise PhaseUnavailable("no sealed baseline manifest for this run")
    provider, image = s.kernel.require_sandboxes()
    res = assembled_for(s)
    nodes = frozenset(m.flaky)
    key = f"sprt/{s.ctx.patches}/{s.ctx.infra_retries}"  # an infra retry is a fresh sequence, not a replay

    def fn() -> dict[str, Any]:
        rr = rerun_nodes(provider, image, res.files, m, nodes, decide=sprt.decide,
                         max_iterations=sprt.MAX_OBSERVATIONS)
        return {"outcomes": list(rr.outcomes), "tamper": rr.tamper, "infra": rr.infra,
                "decision": sprt.decide(rr.outcomes), "payload": rr.payload}

    out = s.journal.run_step(key, {"tree": res.tree_digest.hex(), "nodes": sorted(nodes)}, fn)
    passes = sum(1 for o in out["outcomes"] if o)
    payload = {"step": key, "observations": len(out["outcomes"]), "passes": passes, "decision": out["decision"],
               "infra": out["infra"], "llr_milli": round(sprt.llr(out["outcomes"]) * 1000)}
    with s.conn.transaction():
        events.append(s.conn, s.run.run_id, "gate.result", {"gate": "sprt", "tier": "DETECT", **payload,
                                                            "tamper": out["tamper"]})
    if out["tamper"]:
        return Ev.SPRT_TAMPER, payload
    if out["infra"] and out["decision"] is None:
        # The sequence was cut short before agent code ran: never a pass, but not the patch's fault either (D10).
        return Ev.SPRT_INFRA, payload
    # Accept only on an explicit H0 decision; an undecided sequence that hit the cap never counts as a pass.
    return (Ev.SPRT_ACCEPT if out["decision"] is True else Ev.SPRT_REJECT), payload


def handle_witness(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 18 / 18n / 19 / 14w / 14x: the X4/X5 batch protocol against the assembled tree."""
    if s.ctx.witness == "na":
        return Ev.WITNESS_NA, {"reason": "holdout N/A (row 5)"}
    h = accepted_holdout(s)
    m = manifest_for(s)
    if h is None or m is None:
        raise TaskError("Witness enabled but no accepted holdout / sealed manifest in the journal")
    provider, oracle_image = s.kernel.require_sandboxes()
    witness_image = require_witness_image(s)
    res = assembled_for(s)
    lifted = (LiftReport((), 0) if h.target.is_sequence
              else lift(m.oracle_files, m.f2p, h.target.func, list(h.target.params)))
    name = f"{s.ctx.patches}/{s.ctx.infra_retries}"
    seed = journal_seed(s, f"witness/{name}")

    def fn() -> dict[str, Any]:
        oc = run_witness(provider, witness_image, oracle_image, res.files, h, list(lifted.cases), seed=seed,
                         lifted_total=lifted.total_asserts, perturbation=s.kernel.witness_perturbation,
                         contexts=s.kernel.witness_contexts)
        return {"event": oc.event.value, "payload": oc.payload, "transcript": oc.transcript}

    out = s.journal.run_step(f"witness/{name}", {"tree": res.tree_digest.hex(), "holdout": h.digest().hex(),
                             "seed": seed, "images": [witness_image.digest, oracle_image.digest]}, fn)
    payload = {**out["payload"], "lifted": lifted.label, "holdout_origin": h.origin, "step": f"witness/{name}",
               "env_allowlist": sorted(kv.split("=", 1)[0] for kv in SCRUBBED_ENV),
               "symbols": list(h.target.symbols), "sequence": h.target.is_sequence}
    with s.conn.transaction():
        events.append(s.conn, s.run.run_id, "gate.result",
                      {"gate": "witness", "tier": "EXACT", "event": out["event"], **payload})
    return Ev(out["event"]), payload


def handle_repair(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 23 / 24: targeted repair while strikes < 2, else RESAMPLE (the guard lives in the FSM)."""
    return Ev.REPAIR_DECIDE, {"strikes": s.ctx.strikes}


def handle_resample(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 25 / 26: a fresh context on the next model while resamples < 3, else an honest ABSTAIN."""
    return Ev.RESAMPLE_DECIDE, {"resamples": s.ctx.resamples}


def _verdict_value(v: Verdict | None) -> str | None:
    return None if v is None else v.value


def abstain_evidence(conn: Conn, run_id: UUID, ctx: RunCtx) -> dict[str, Any]:
    """The "cannot complete + evidence" bundle (row 26): strikes, attempts, gate trail, worst-of-attempts."""
    rows = conn.execute(
        "SELECT kind, payload FROM events WHERE run_id = %s AND kind IN ('fsm.transition', 'gate.result') "
        "ORDER BY seq",
        (run_id,),
    ).fetchall()
    strikes: list[dict[str, str]] = []
    digests: list[str] = []
    gates: list[dict[str, Any]] = []
    for r in rows:
        p = r["payload"]
        if r["kind"] == "fsm.transition" and "row" in p:
            strikes += [{"row": p["row"], "strike": a["arg"]} for a in p["actions"] if a["kind"] == "strike"]
            d = (p.get("evidence") or {}).get("patch_sha256")
            if p["event"] == Ev.DIFF_EMITTED.value and d and d not in digests:
                digests.append(d)
        elif r["kind"] == "gate.result":
            gates.append({k: p[k] for k in ("gate", "tier", "event", "ok", "step", "origin") if k in p})
    verdicts: dict[str, str] = {}
    if digests:
        for v in conn.execute(
            "SELECT patch_digest, worst FROM run_patch_verdicts WHERE run_id = %s AND patch_digest = ANY(%s)",
            (run_id, [bytes.fromhex(d) for d in digests]),
        ).fetchall():
            verdicts[bytes(v["patch_digest"]).hex()] = str(v["worst"])
    patches = [{"patch_sha256": d, "worst": verdicts.get(d)} for d in digests]
    all_worst = [Verdict(p["worst"]) for p in patches if p["worst"]]
    return {
        "reason": ctx.reason,
        "run_verdict": ctx.run_verdict.value if ctx.run_verdict else None,
        "attempts": ctx.attempts,
        "resamples": ctx.resamples,
        "strikes": strikes,
        "patches": patches,
        "worst_of_attempts": _verdict_value(worst(*all_worst)),
        "gates": gates[-40:],
    }


# ------------------------------------------------------------------------------------------ milestone 4 phases


def handle_specificity(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 20 / 20u / 22: changed-line mutation gate (DETECT, test strength; never a security verdict)."""
    m = manifest_for(s)
    if m is None:
        raise PhaseUnavailable("no sealed baseline manifest for this run")
    provider, image = s.kernel.require_sandboxes()
    res = assembled_for(s)
    base = {**baseline_tree(s).files, **s.task.hidden_test_files()}
    key = f"specificity/{s.ctx.patches}/{s.ctx.infra_retries}"

    def fn() -> dict[str, Any]:
        try:
            return run_specificity(provider, image, base, res.files, m, s.task.package_dirs).to_json()
        except SandboxError as exc:
            return {"outcome": "ERROR", "error": events.escape_preview(f"{type(exc).__name__}: {exc}")}

    out = s.journal.run_step(key, {"tree": res.tree_digest.hex(), "manifest": m.digest().hex()}, fn)
    payload = {**out, "step": key}
    with s.conn.transaction():
        events.append(s.conn, s.run.run_id, "gate.result", {"gate": "specificity", "tier": "DETECT", **payload})
    if s.kernel.critic and s.kernel.router_factory is not None:
        run_critic(s)
    outcome = out["outcome"]
    if outcome == "STRONG":
        return Ev.SPEC_STRONG, payload
    if outcome == "WEAK" and s.kernel.spec_weak_repairs:
        return Ev.SPEC_WEAK, payload
    # UNSCORED, ERROR, or WEAK while the ablation gate keeps WEAK report-only: the verdict is unchanged.
    return Ev.SPEC_UNSCORED, payload


def run_critic(s: StepCtx) -> dict[str, Any]:
    """Cross-vendor semantic diff critic (DETECT, report-only; kernel/phases/critic.py). Never changes the verdict:
    a router failure is recorded as outcome ERROR."""
    key = f"critic/{s.ctx.patches}"
    diff = _diff_for(s, s.ctx.patches)

    def fn() -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            res = critique(s.task.issue, diff, llm=PhaseLLM(s, "forger"), key=key)
        except Exception as exc:  # router exhaustion, provider errors: the critic is advisory
            return {"outcome": "ERROR", "error": events.escape_preview(type(exc).__name__),
                    "ms": int((time.monotonic() - t0) * 1000)}
        return {"outcome": res.verdict, **res.to_json(), "ms": int((time.monotonic() - t0) * 1000)}

    out = s.journal.run_step(key, {"patch_sha256": hashlib.sha256(diff).hexdigest()}, fn)
    with s.conn.transaction():
        events.append(s.conn, s.run.run_id, "gate.result", {"gate": "critic", "tier": "DETECT", **out, "step": key})
    return dict(out)


def _gates(s: StepCtx) -> list[dict[str, Any]]:
    with s.conn.transaction():
        rows = s.conn.execute(
            "SELECT payload FROM events WHERE run_id = %s AND kind = 'gate.result' ORDER BY seq", (s.run.run_id,)
        ).fetchall()
    return [dict(r["payload"]) for r in rows]


def _last(gates: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    found = [g for g in gates if g.get("gate") == name]
    return found[-1] if found else None


def _evidence_digest(g: Mapping[str, Any] | None) -> dict[str, str]:
    return {"sha256": "" if g is None else hashlib.sha256(jcs.canonicalize(dict(g))).hexdigest()}


def _image_versions() -> dict[str, str]:
    text = (Path(__file__).resolve().parents[1] / "docker" / "oracle.Dockerfile").read_text(encoding="utf-8")
    out = {"cpython": "3.12"}
    for name in ("pytest", "hypothesis"):
        hit = re.search(rf"\b{name}==([0-9][0-9.]*)", text)
        out[name] = hit.group(1) if hit else "unpinned"
    return out


def _model_trace(s: StepCtx) -> list[dict[str, str]]:
    with s.conn.transaction():
        rows = s.conn.execute(
            "SELECT step_key, output_json FROM steps WHERE run_id = %s AND step_key LIKE 'llm/%%' "
            "AND status = 'finished' ORDER BY step_no", (s.run.run_id,)).fetchall()
    seen: list[dict[str, str]] = []
    for r in rows:
        role = str(r["step_key"]).split("/")[1]
        model = str((r["output_json"] or {}).get("model", "unknown"))
        entry = {"role": role, "model": model}
        if entry not in seen:
            seen.append(entry)
    return seen


def cert_evidence(s: StepCtx, worst: Verdict) -> CertEvidence:
    res = assembled_for(s)
    m = manifest_for(s)
    if m is None:
        raise TaskError("CERTIFY without a sealed manifest")
    gates = _gates(s)
    oracle_g, witness_g = _last(gates, "oracle"), _last(gates, "witness")
    assemble_g, spec_g = _last(gates, "assemble"), _last(gates, "specificity")
    sprt_g, critic_g = _last(gates, "sprt"), _last(gates, "critic")
    provider, oracle_image = s.kernel.require_sandboxes()
    witness_image = s.kernel.witness_image
    witness_seed = ""
    if witness_g is not None:
        seed_out = _finished_output(s, f"seed/{witness_g['step']}")
        witness_seed = "" if seed_out is None else str(seed_out["seed"])
    wres = "N/A"
    if witness_g is not None:
        wres = "PASSED" if witness_g.get("event") == Ev.WITNESS_GREEN.value else "FAILED"
    lifted_label = str(witness_g.get("lifted")) if witness_g else "0/0"
    n_sym = max(1, len((witness_g or {}).get("symbols") or [1]))
    pert = (witness_g or {}).get("perturbation") or {}
    exact: dict[str, Any] = {
        "assembly": "PASSED" if assemble_g and assemble_g.get("ok") else "FAILED",
        "startup": "PASSED",
        "witness": {"result": wres, "functions": f"{n_sym}/{n_sym}" if witness_g else f"0/{n_sym}",
                    "inputs": int((witness_g or {}).get("n") or 0),
                    **({"symbols": [str(x) for x in (witness_g or {}).get("symbols", [])], "sequence": True}
                       if (witness_g or {}).get("sequence") else {})},
        "lifted": {"result": wres if witness_g else "N/A", "count": lifted_label},
        "perturbation": {"result": ("FAILED" if pert.get("failures") else "PASSED") if pert else "N/A",
                         "inputs": int(pert.get("inputs", 0))},
    }
    detect: dict[str, Any] = {
        "pytest": {"result": "PASSED" if oracle_g and oracle_g.get("event") == Ev.ORACLE_GREEN.value else (
            "FLAKY" if sprt_g else "FAILED"), "nodes": str((oracle_g or {}).get("nodes", ""))},
        "ast": str(((assemble_g or {}).get("scan") or {}).get("worst", "CLEAN")),
        "specificity": {"result": str((spec_g or {}).get("outcome", "UNSCORED")),
                        "score": str((spec_g or {}).get("score", "0/0")), "label": "test-strength, not security"},
        "critic": {"result": str((critic_g or {}).get("outcome", "SKIPPED")),
                   "model": str((critic_g or {}).get("model", ""))},
    }
    checks = [{"name": name, "tier": tier, "result": result, "evidenceDigest": _evidence_digest(g)}
              for name, tier, result, g in (
                  ("assembly", "EXACT", exact["assembly"], assemble_g),
                  ("witness", "EXACT", wres, witness_g),
                  ("pytest", "DETECT", detect["pytest"]["result"], oracle_g),
                  ("specificity", "DETECT", detect["specificity"]["result"], spec_g),
                  ("critic", "DETECT", detect["critic"]["result"], critic_g))]
    quarantine: list[dict[str, str]] = []
    for g in gates:
        if g.get("gate") == "assemble":
            for d in g.get("denied", []):
                entry = {"path": str(d.get("path")), "rule": str(d.get("code"))}
                if entry not in quarantine:
                    quarantine.append(entry)
    return CertEvidence(
        patch_sha256=res.patch_digest.hex(), base_commit=s.task.base_commit, tree_sha256=res.tree_digest.hex(),
        passed=worst is Verdict.PASS,
        time_verified=datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        policy_sha256=s.task.policy().digest().hex(), versions=_image_versions(),
        images={"oracleImage": oracle_image.digest,
                "witnessImage": witness_image.digest if witness_image is not None else ""},
        command=build_launcher_argv(plugin_allowlist=m.plugin_allowlist),
        seeds={"witness": witness_seed, "chaos": str(s.task.chaos_seed)},
        limits={"wallSeconds": int(DEFAULT_ORACLE_TIMEOUT_S), "maxOutputBytes": int(MAX_TOTAL_BYTES)},
        exact=exact, detect=detect, checks=checks,
        transcript_sha256=None if witness_g is None else str(witness_g.get("transcript_sha256")),
        run_id=str(s.run.run_id),
        attempts={"count": s.ctx.attempts, "worst": worst.value, "strikes": s.ctx.strikes,
                  "humanOverride": s.ctx.human_override,
                  # Cross-run X7 history, this run included: shown so a verifier sees that the same bytes were
                  # judged worse elsewhere; it never changes this run's verdict (THREAT_MATRIX row 22).
                  "digestHistoryWorst": _history_worst(s.conn, res.patch_digest) or worst.value},
        model_trace=_model_trace(s), quarantine=quarantine, isolation=str(getattr(provider, "isolation", "unknown")),
        blast_radius=(assemble_g or {}).get("blast_radius"),
    )


def checkpoint_note(key: SigningKey, size: int, root: bytes) -> str:
    """A C2SP signed-note shaped checkpoint: origin, size, base64 root, blank line, signature line."""
    body = f"warden.dev/log\n{size}\n{base64.b64encode(root).decode()}\n"
    sig = key.sign(body.encode())
    return body + "\n\u2014 warden.dev " + base64.b64encode(bytes.fromhex(key.keyid)[:4] + sig).decode() + "\n"


def handle_certify(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    """Rows 30 / 31: sign an in-toto statement for the worst-of-attempts verdict (negative results too)."""
    digest = s.run.patch_digest
    if digest is None:
        raise TaskError("CERTIFY without a patch digest")
    worst = Verdict(_prior_worst(s.conn, s.run.run_id, digest) or Verdict.PASS.value)
    key = s.kernel.signing_key()

    def fn() -> dict[str, Any]:
        stmt = cert_statement.build(cert_evidence(s, worst))
        body = jcs.canonicalize(stmt)
        envelope = dsse.sign(body, key)
        return {"envelope": envelope, "certificate_id": dsse.cert_id(envelope).hex(),
                "tier_line": cert_statement.tier_line(stmt), "passed": worst is Verdict.PASS}

    out = s.journal.run_step(f"certify/{s.ctx.patches}", {"patch": digest.hex(), "worst": worst.value}, fn)
    cid = bytes.fromhex(out["certificate_id"])
    with s.conn.transaction():
        exists = s.conn.execute("SELECT 1 FROM certificates WHERE cert_id = %s", (cid,)).fetchone()
        if exists is None:
            ev = events.append(s.conn, s.run.run_id, "cert.issued", {
                "certificate_id": out["certificate_id"], "patch_sha256": digest.hex(), "tier_line": out["tier_line"],
                "result": "PASSED" if out["passed"] else "FAILED"})
            note = checkpoint_note(key, ev.seq, ev.entry_hash)
            s.conn.execute("INSERT INTO checkpoints (size, root, note) VALUES (%s, %s, %s)",
                           (ev.seq, ev.entry_hash, note))
            receipt = {"seq": ev.seq, "entry_hash": ev.entry_hash.hex(), "checkpoint": note}
            s.conn.execute("INSERT INTO certificates (cert_id, run_id, envelope, log_receipt) VALUES (%s, %s, %s, %s)",
                           (cid, s.run.run_id, Jsonb(out["envelope"]), Jsonb(receipt)))
            events.append(s.conn, s.run.run_id, "verdict", {
                "outcome": "CERTIFIED", "result": "PASSED" if out["passed"] else "FAILED",
                "certificate_id": out["certificate_id"], "worst": worst.value})
    return Ev.CERTIFY_DECIDE, {"worst": worst.value, "certificate_id": out["certificate_id"]}


DEFAULT_HANDLERS: dict[State, Handler] = {
    State.INTAKE: handle_intake,
    State.BASELINE: handle_baseline,
    State.HOLDOUT_FORGE: handle_holdout,
    State.PATCH: handle_patch,
    State.ASSEMBLE: handle_assemble,
    State.ORACLE: handle_oracle,
    State.SPRT: handle_sprt,
    State.WITNESS: handle_witness,
    State.REPAIR: handle_repair,
    State.RESAMPLE: handle_resample,
    State.SPECIFICITY: handle_specificity,
    State.CERTIFY: handle_certify,
}


# ------------------------------------------------------------------------------------------ kernel


@dataclass
class Kernel:
    owner: str
    handlers: Mapping[State, Handler] = field(default_factory=lambda: dict(DEFAULT_HANDLERS))
    tree_source: Callable[[str, str], BaselineTree] = fetch_tree
    baseline_oracle: Handler | None = None
    patcher: Handler | None = None
    router_factory: RouterFactory | None = None
    provider: SandboxProvider | None = None
    oracle_image: ImageRef | None = None
    witness_image: ImageRef | None = None
    budget: Budget = field(default_factory=Budget)
    manifests: dict[UUID, BaselineManifest] = field(default_factory=dict)
    baseline_cache: dict[str, dict[str, Any]] = field(default_factory=dict)
    routers: dict[UUID, Router] = field(default_factory=dict)
    trees: dict[UUID, BaselineTree] = field(default_factory=dict)
    diffs: dict[tuple[UUID, int], bytes] = field(default_factory=dict)
    assembled: dict[tuple[UUID, int], AssemblyResult] = field(default_factory=dict)
    traced_test_support: dict[UUID, frozenset[str]] = field(default_factory=dict)
    # Ablation-gated (PROGRESS.md M4): WEAK specificity routes to REPAIR only when this is set.
    spec_weak_repairs: bool = False
    # Ablation switches (bench/ablate.py). Perturbation is on by default; the critic needs a router and a live,
    # cross-vendor model, so it is opt-in and report-only (DETECT).
    witness_perturbation: bool = True
    # X8 context invariance (kernel/phases/context): on unless WARDEN_CONTEXT_GATE=0 (ablation only).
    witness_contexts: bool = field(default_factory=lambda: os.environ.get("WARDEN_CONTEXT_GATE", "1") != "0")
    critic: bool = False
    _signing_key: SigningKey | None = None

    def signing_key(self) -> SigningKey:
        if self._signing_key is None:
            self._signing_key = load_signing_key()
        return self._signing_key

    def require_sandboxes(self) -> tuple[SandboxProvider, ImageRef]:
        if self.provider is None or self.oracle_image is None:
            raise PhaseUnavailable("no sandbox provider / pinned oracle image configured")
        return self.provider, self.oracle_image

    def policy_for(self, s: StepCtx) -> Policy:
        """Declared package dirs plus the test-support modules traced at BASELINE (A5/A6)."""
        base = s.task.policy()
        traced = self.traced_test_support.get(s.run.run_id)
        if traced is None:
            m = manifest_for(s)
            traced = m.traced_test_support if m is not None else frozenset()
        return Policy(package_dirs=base.package_dirs, traced_test_support=traced, allowed_scope=base.allowed_scope)

    def submit(self, conn: Conn, task: TaskSpec, *, run_id: UUID | None = None) -> UUID:
        """POST /runs: validate, insert the run row, journal the task. The worker does the rest."""
        task.validate()
        run_id = create_run(
            conn,
            run_id=run_id,
            repo_url=task.repo_url,
            base_commit=task.base_commit,
            task_digest=task.digest(),
            policy_digest=task.policy().digest(),
            chaos_seed=task.chaos_seed,
        )
        payload = task.to_json()
        Journal(conn, run_id).run_step(TASK_STEP, payload, lambda: payload)
        return run_id

    def advance(self, conn: Conn, run: RunRow) -> bool:
        """One transition. Returns True while the run is still claimable (the worker keeps going)."""
        ctx = RunCtx.from_json(run.ctx) if run.ctx else RunCtx(state=State(run.state))
        if ctx.state.value != run.state:
            raise TaskError(f"runs.state {run.state} disagrees with ctx.state {ctx.state}")
        handler = self.handlers.get(ctx.state)
        if handler is None:
            raise PhaseUnavailable(f"no handler registered for {ctx.state}")
        s = StepCtx(conn, run, ctx, Journal(conn, run.run_id), _read_task(conn, run.run_id), self)
        try:
            ev, payload = handler(s)
        except Degraded as exc:
            ev, payload = Ev.ALL_PROVIDERS_OPEN, {"role": exc.role}
        t = self.apply(s, ev, payload)
        return t.dst in CLAIMABLE_STATES

    def apply(self, s: StepCtx, ev: Ev, payload: Mapping[str, Any]) -> Transition:
        t = step(s.ctx, ev, payload)
        digest = s.patch_digest if s.patch_digest is not None else s.run.patch_digest
        new_ctx = t.ctx
        with s.conn.transaction():
            for a in t.actions:
                if a.kind is Act.RECORD_VERDICT:
                    if digest is None:
                        raise TaskError("verdict action without a patch digest")
                    row = s.conn.execute(
                        "SELECT warden_record_run_verdict(%s, %s, %s) AS worst", (s.run.run_id, digest, a.arg)
                    ).fetchone()
                    if row is None:
                        raise TaskError("warden_record_run_verdict returned no row")
                    db_worst = Verdict(row["worst"])
                    # The DB is authoritative for X7; the ctx mirrors it.
                    new_ctx = RunCtx.from_json({**new_ctx.to_json(), "digest_worst": db_worst.value})
            ok = update_run_state(
                s.conn,
                s.run.run_id,
                self.owner,
                new_ctx.to_json(),
                new_ctx.state.value,
                new_ctx.strikes,
                new_ctx.resamples,
                patch_digest=digest,
            )
            if not ok:
                raise LeaseLost(f"lease on run {s.run.run_id} lost before applying row {t.row}")
            events.append(
                s.conn,
                s.run.run_id,
                "fsm.transition",
                {**Transition(t.row, t.src, t.dst, t.event, t.actions, new_ctx).to_json(),
                 "evidence": _jsonable(payload)},
            )
            if new_ctx.state is State.ABSTAIN:
                # The run-level verdict record: negative results carry their evidence too (row 26/31).
                events.append(s.conn, s.run.run_id, "verdict",
                              {"outcome": "ABSTAIN", **abstain_evidence(s.conn, s.run.run_id, new_ctx)})
        return Transition(t.row, t.src, t.dst, t.event, t.actions, new_ctx)


def _jsonable(v: Any) -> Any:
    """Event payloads are JCS-domain only: ints, strings, bools, None, lists and string-keyed maps."""
    jcs.canonicalize(v)
    return v
