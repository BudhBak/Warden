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
from kernel.llm.errors import AllProvidersOpen
from kernel.llm.providers import LLMRequest, LLMResponse
from kernel.llm.router import Router
from kernel.phases.baseline import BaselineError, BaselineTree, fetch_tree
from kernel.phases.baseline_oracle import BaselineManifest, BaselineUnsupported, run_baseline
from kernel.phases.oracle import run_oracle
from kernel.sandboxes.base import ImageRef, SandboxDead, SandboxError, SandboxProvider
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
        return self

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


DEFAULT_HANDLERS: dict[State, Handler] = {
    State.INTAKE: handle_intake,
    State.BASELINE: handle_baseline,
    State.PATCH: handle_patch,
    State.ASSEMBLE: handle_assemble,
    State.ORACLE: handle_oracle,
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
    manifests: dict[UUID, BaselineManifest] = field(default_factory=dict)
    baseline_cache: dict[str, dict[str, Any]] = field(default_factory=dict)
    routers: dict[UUID, Router] = field(default_factory=dict)
    trees: dict[UUID, BaselineTree] = field(default_factory=dict)
    diffs: dict[tuple[UUID, int], bytes] = field(default_factory=dict)
    assembled: dict[tuple[UUID, int], AssemblyResult] = field(default_factory=dict)
    traced_test_support: dict[UUID, frozenset[str]] = field(default_factory=dict)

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
        return Policy(package_dirs=base.package_dirs, traced_test_support=traced)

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
