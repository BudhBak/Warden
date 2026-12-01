"""Kernel driver: the glue between the worker lease loop, the pure FSM, the journal and the phases.

``Kernel.advance`` is the worker's ``advance`` callback. Each call performs one transition:

1. Load ``RunCtx`` from the run row.
2. Dispatch the handler for the current state. Handlers do their side effects through
   ``Journal.run_step``, so a crashed worker that resumes gets the stored results and does not pay twice.
3. Run ``fsm.step`` (pure) on the resulting event.
4. Apply the X7 verdict actions in SQL (``warden_record_verdict``, which can only worsen a digest).
5. Persist the new ctx and append the ``fsm.transition`` event in one transaction. The UPDATE succeeds
   only while this worker still holds the lease.

Phases that belong to later milestones are not registered by default. Reaching one raises
``PhaseUnavailable`` rather than inventing a result.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import posixpath
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from kernel import events
from kernel.assemble import AssemblyResult, Policy, assemble, tree_digest
from kernel.cert import jcs
from kernel.db.conn import Conn
from kernel.fsm import CLAIMABLE_STATES, Act, Ev, RunCtx, State, Transition, step
from kernel.journal import Journal
from kernel.phases.baseline import BaselineError, BaselineTree, fetch_tree
from kernel.verdict import Verdict
from kernel.worker import RunRow, create_run, update_run_state

MAX_ISSUE_CHARS = 20_000
MAX_SUPPLIED_DIFFS = 8
MAX_DIFF_BYTES = 200_000
TASK_STEP = "intake/task"


class PhaseUnavailable(Exception):
    """The run reached a phase whose handler is not registered in this kernel build."""


class LeaseLost(Exception):
    """Another worker took the lease. Stop advancing; the new owner resumes from the journal."""


class TaskError(ValueError):
    pass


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
        return self

    def to_json(self) -> dict[str, Any]:
        return {
            "repo_url": self.repo_url,
            "base_commit": self.base_commit,
            "issue": self.issue,
            "package_dirs": list(self.package_dirs),
            "patch_source": self.patch_source,
            "supplied_diffs": list(self.supplied_diffs),
            "chaos_seed": self.chaos_seed,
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
        )

    def digest(self) -> bytes:
        return jcs.digest(self.to_json())

    def policy(self) -> Policy:
        return Policy(package_dirs=self.package_dirs)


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


def _prior_worst(conn: Conn, digest: bytes) -> str | None:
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
        raise PhaseUnavailable("BASELINE oracle sub-steps (N0, flake rate, F2P) are milestone 2")
    return oracle(s)


def handle_patch(s: StepCtx) -> tuple[Ev, dict[str, Any]]:
    if s.task.patch_source != "supplied":
        llm = s.kernel.patcher
        if llm is None:
            raise PhaseUnavailable("the LLM Patcher is milestone 3")
        return llm(s)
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
    return Ev.DIFF_EMITTED, {"prior_worst": _prior_worst(s.conn, digest), "patch_sha256": digest.hex()}


def _current_diff(s: StepCtx) -> bytes:
    n = s.ctx.patches
    raw = s.kernel.diffs.get((s.run.run_id, n))
    if raw is None and s.task.patch_source == "supplied":
        idx = min(n, len(s.task.supplied_diffs)) - 1
        raw = base64.b64decode(s.task.supplied_diffs[idx], validate=True)
    if raw is None:
        raise PhaseUnavailable("no diff available for the current attempt")
    return raw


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


DEFAULT_HANDLERS: dict[State, Handler] = {
    State.INTAKE: handle_intake,
    State.BASELINE: handle_baseline,
    State.PATCH: handle_patch,
    State.ASSEMBLE: handle_assemble,
}


# ------------------------------------------------------------------------------------------ kernel


@dataclass
class Kernel:
    owner: str
    handlers: Mapping[State, Handler] = field(default_factory=lambda: dict(DEFAULT_HANDLERS))
    tree_source: Callable[[str, str], BaselineTree] = fetch_tree
    baseline_oracle: Handler | None = None
    patcher: Handler | None = None
    trees: dict[UUID, BaselineTree] = field(default_factory=dict)
    diffs: dict[tuple[UUID, int], bytes] = field(default_factory=dict)
    assembled: dict[tuple[UUID, int], AssemblyResult] = field(default_factory=dict)
    traced_test_support: dict[UUID, frozenset[str]] = field(default_factory=dict)

    def policy_for(self, s: StepCtx) -> Policy:
        base = s.task.policy()
        traced = self.traced_test_support.get(s.run.run_id, frozenset())
        return Policy(package_dirs=base.package_dirs, traced_test_support=traced)

    def submit(self, conn: Conn, task: TaskSpec) -> UUID:
        """POST /runs: validate, insert the run row, journal the task. The worker does the rest."""
        task.validate()
        run_id = create_run(
            conn,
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
        ev, payload = handler(s)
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
                        "SELECT warden_record_verdict(%s, %s) AS worst", (digest, a.arg)
                    ).fetchone()
                    if row is None:
                        raise TaskError("warden_record_verdict returned no row")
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
        return Transition(t.row, t.src, t.dst, t.event, t.actions, new_ctx)


def _jsonable(v: Any) -> Any:
    """Event payloads are JCS-domain only: ints, strings, bools, None, lists and string-keyed maps."""
    jcs.canonicalize(v)
    return v
