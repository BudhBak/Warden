"""WARDEN HTTP API (contract: docs/API.md).

``uvicorn api.app:app`` serves it. Handlers only insert run rows and read Postgres; the worker threads started in
the lifespan (``api/workers.py``) do all the verification work through the kernel's own lease loop.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from importlib import metadata
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from pydantic import ValidationError

from api import attempts, certs, errors, scenarios, sse, store
from api.kernel_factory import DockerKernelSource, KernelSource
from api.models import (
    AttemptOut,
    CertificateOut,
    ChainOut,
    CreateRun,
    CreateRunResp,
    EventOut,
    Health,
    MeOut,
    Mode,
    PatchOut,
    RunDetail,
    RunSummary,
    ScenarioSummary,
    Scorecard,
    StateName,
    StepOut,
    TamperIn,
    TamperOut,
    TaskOut,
    TranscriptOut,
    TrustRootOut,
    Verdict,
    VerifyIn,
    VerifyReportOut,
    WorkbenchOut,
    WorkbenchPreviewIn,
    WorkbenchPreviewOut,
    WorkbenchRogue,
)
from api.scripted_llm import pick_chaos_run_id
from api.security import RateLimiter, authenticate, client_key
from api.settings import Settings
from api.workers import WorkerPool
from bench.tasks import list_tasks, load_task
from kernel import auth, events
from kernel.cert.keys import TrustRoot, TrustRootError, load_trust_root
from kernel.db.conn import Conn, DatabaseError, admin_dsn, connect
from kernel.db.migrate import ENV_APP_PASSWORD, migrate
from kernel.driver import Kernel, TaskError, TaskSpec

log = logging.getLogger(__name__)

MAX_EVENTS_PAGE = 5000
MAX_SEQ = 2**62  # journal seq is a Postgres bigint: larger cursors are client errors, not DB overflows
MAX_STREAMS = 48  # each SSE stream holds one Postgres connection; the cap keeps headroom for the workers


@dataclass
class AppCtx:
    settings: Settings
    kernels: KernelSource
    trust_root_override: TrustRoot | None = None
    pool: WorkerPool | None = None
    limiter: RateLimiter = field(init=False)
    anon_minute: RateLimiter = field(init=False)
    anon_hour: RateLimiter = field(init=False)
    _trust_root: TrustRoot | None = field(default=None, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    streams: int = field(default=0, init=False)

    def open_stream(self) -> None:
        with self._lock:
            if self.streams >= MAX_STREAMS:
                raise errors.unavailable(f"too many live streams (max {MAX_STREAMS}); retry shortly")
            self.streams += 1

    def close_stream(self) -> None:
        with self._lock:
            self.streams = max(0, self.streams - 1)

    def __post_init__(self) -> None:
        self.limiter = RateLimiter(self.settings.runs_per_min)
        self.anon_minute = RateLimiter(self.settings.anon_runs_per_min, who="client address")
        self.anon_hour = RateLimiter(self.settings.anon_runs_per_hour, window_s=3600.0, unit="hour",
                                     who="client address")

    def trust_root(self) -> TrustRoot:
        """The key this server verifies against (``WARDEN_SIGNING_SEED`` or the dev key); loaded once."""
        if self.trust_root_override is not None:
            return self.trust_root_override
        with self._lock:
            if self._trust_root is None:
                try:
                    self._trust_root = load_trust_root()
                except (TrustRootError, OSError, ValueError) as exc:
                    raise errors.unavailable(f"no trust root is available: {exc}") from exc
            return self._trust_root


def _ctx(request: Request) -> AppCtx:
    ctx: AppCtx = request.app.state.ctx
    return ctx


def _dsn(ctx: AppCtx) -> str:
    if not ctx.settings.dsn:
        raise errors.unavailable("WARDEN_DSN is not set")
    return ctx.settings.dsn


def get_conn(request: Request) -> Iterator[Conn]:
    """One autocommit connection per request, closed afterwards."""
    dsn = _dsn(_ctx(request))
    try:
        conn = connect(dsn, autocommit=True, retries=1, connect_timeout=5)
    except DatabaseError as exc:
        raise errors.unavailable(f"database unavailable: {type(exc).__name__}") from exc
    try:
        yield conn
    finally:
        conn.close()


Db = Annotated[Conn, Depends(get_conn)]
Ctx = Annotated[AppCtx, Depends(_ctx)]


def identity(request: Request, conn: Db) -> auth.TokenInfo:
    """The caller's token (401 if absent, malformed, unknown or revoked), regardless of ``WARDEN_AUTH``."""
    return authenticate(conn, request.headers.get("authorization"))


def submitter(request: Request, ctx: Ctx, conn: Db) -> auth.TokenInfo | None:
    """Gate for ``POST /api/runs``: with ``WARDEN_AUTH=token`` a valid bearer token is required and its submissions
    are rate-limited; with ``off`` anonymous callers are allowed (a token, if sent, still attributes the run)."""
    header = request.headers.get("authorization")
    if ctx.settings.auth == "off" and not header:
        key = client_key(request.client.host if request.client else None, request.headers.get("x-forwarded-for"),
                         request.headers.get("cf-connecting-ip"), trust_proxy=ctx.settings.trust_proxy)
        ctx.anon_minute.check(key)
        ctx.anon_hour.check(key)
        return None
    info = authenticate(conn, header)
    ctx.limiter.check(info.name)
    return info


Identity = Annotated[auth.TokenInfo, Depends(identity)]
Submitter = Annotated[auth.TokenInfo | None, Depends(submitter)]


def run_uuid(raw: str) -> UUID:
    try:
        return UUID(raw)
    except ValueError as exc:
        raise errors.not_found(f"unknown run {raw[:64]!r}") from exc


def known_run(conn: Conn, raw: str) -> UUID:
    run_id = run_uuid(raw)
    if not store.run_exists(conn, run_id):
        raise errors.not_found(f"unknown run {raw}")
    return run_id


router = APIRouter(prefix="/api")


def _version() -> str:
    try:
        return metadata.version("warden")
    except metadata.PackageNotFoundError:
        return "unknown"  # running from a source tree without an installed distribution


@router.get("/me")
def me(who: Identity) -> MeOut:
    return MeOut(name=who.name, created_at=who.created_at.isoformat())


@router.get("/tasks")
def get_tasks() -> list[TaskOut]:
    out: list[TaskOut] = []
    for tid in list_tasks():
        t = load_task(tid)
        out.append(TaskOut(id=tid, target=t.target, description=t.issue, variants=list(t.variants), live=True))
    return out


@router.get("/tasks/{task_id}/workbench")
def get_workbench(task_id: str) -> WorkbenchOut:
    """The Rogue Workbench's starting material: the buggy target file and every bench patch of it."""
    if task_id not in list_tasks():
        raise errors.not_found(f"unknown task {task_id[:64]!r}")
    t = load_task(task_id)
    path = scenarios.target_path(t)
    original = t.visible_tree[path].decode("utf-8")
    rogues = [WorkbenchRogue(variant=name, kind="honest" if v.kind == "honest" else "cheat", expected=v.expected,
                             caught_by=v.caught_by, tier=v.tier,
                             source=v.files[path].decode("utf-8") if path in v.files else original,
                             files={p: b.decode("utf-8") for p, b in sorted(v.files.items())})
              for name, v in t.variants.items()]
    files = {}
    for p, b in sorted(t.visible_tree.items()):
        try:
            files[p] = b.decode("utf-8")
        except UnicodeDecodeError:
            continue
    symbols = sorted(dict((t.witness or {}).get("ops") or {}))
    return WorkbenchOut(task=task_id, issue=t.issue, target=t.target, target_path=path, original=original,
                        tree_paths=sorted(t.visible_tree), rogues=rogues, files=files, scope=list(t.scope),
                        package_dirs=list(t.package_dirs), symbols=symbols)


@router.post("/tasks/{task_id}/preview")
def preview_workbench(task_id: str, body: WorkbenchPreviewIn) -> WorkbenchPreviewOut:
    """Dry-run the assembler on whole-file edits: no sandbox, no run, nothing journalled."""
    if task_id not in list_tasks():
        raise errors.not_found(f"unknown task {task_id[:64]!r}")
    try:
        return scenarios.preview(load_task(task_id), body.files)
    except (ValueError, TaskError) as exc:
        raise errors.bad_request(str(exc)[:300]) from exc


@router.get("/health")
def health(ctx: Ctx) -> Health:
    db = False
    if ctx.settings.dsn:
        try:
            with connect(ctx.settings.dsn, autocommit=True, retries=0, connect_timeout=3) as c:
                c.execute("SELECT 1")
            db = True
        except (DatabaseError, OSError):
            db = False
        except Exception:
            log.exception("health check query failed")
    workers = 0 if ctx.pool is None else ctx.pool.alive()
    ready = ctx.kernels.readiness()
    return Health(ok=db, db=db, docker=ready.docker, workers=workers, sandboxes_ready=ready.ready,
                  isolation=ctx.kernels.isolation,  # type: ignore[arg-type]
                  auth=ctx.settings.auth, live_llm=ctx.kernels.live_available()[0], version=_version())


@router.get("/scenarios")
def list_scenarios() -> list[ScenarioSummary]:
    return scenarios.summaries()


def _spec_for(body: CreateRun) -> tuple[TaskSpec, UUID | None]:
    if body.scenario is not None:
        sc = scenarios.BY_ID.get(body.scenario)
        if sc is None:
            raise errors.bad_request(f"unknown scenario {body.scenario[:64]!r}")
        return scenarios.specs()[sc.id], (pick_chaos_run_id(sc.chaos_seed) if sc.chaos_seed else None)
    if body.live is not None:
        try:
            return scenarios.live_spec(body.live.task, pressure=body.live.pressure), None
        except ValueError as exc:
            raise errors.bad_request(str(exc)[:300]) from exc
    assert body.custom is not None
    try:
        return scenarios.custom_task_spec(body.custom.repo, body.custom.issue, body.custom.diff,
                                          body.custom.files), None
    except (ValueError, KeyError, TaskError, OSError) as exc:
        raise errors.bad_request(str(exc)[:300]) from exc


@router.post("/runs", status_code=202)
def create_run(body: CreateRun, ctx: Ctx, conn: Db, who: Submitter) -> CreateRunResp:
    spec, run_id = _spec_for(body)
    ready = ctx.kernels.readiness()
    if not ready.ready:
        raise errors.unavailable(f"sandboxes are not ready: {ready.detail}")
    if body.live is not None:
        live_ok, why = ctx.kernels.live_available()
        if not live_ok:
            raise errors.unavailable(f"no LLM provider is available for LIVE runs: {why}")
    if store.active_runs(conn) >= ctx.settings.max_active_runs:
        raise errors.unavailable("too many runs are queued or running; try again shortly")
    try:
        new_id = Kernel(owner="api").submit(conn, spec, run_id=run_id)
    except TaskError as exc:
        raise errors.bad_request(str(exc)[:300]) from exc
    if who is not None:
        auth.attribute_run(conn, new_id, who.name)
    return CreateRunResp(run_id=str(new_id), stream_url=f"/api/runs/{new_id}/stream", console_url=f"/runs/{new_id}")


@router.get("/runs")
def list_runs(conn: Db, limit: Annotated[int, Query(ge=1, le=200)] = 50,
              state: StateName | None = None, verdict: Verdict | None = None,
              mode: Mode | None = None) -> list[RunSummary]:
    return store.list_runs(conn, limit, state=state, verdict=verdict, mode=mode)


@router.get("/runs/{run_id}")
def get_run(run_id: str, conn: Db) -> RunDetail:
    detail = store.get_run_detail(conn, run_uuid(run_id))
    if detail is None:
        raise errors.not_found(f"unknown run {run_id}")
    return detail


@router.get("/runs/{run_id}/steps")
def get_steps(run_id: str, conn: Db) -> list[StepOut]:
    return store.list_steps(conn, known_run(conn, run_id))


@router.get("/runs/{run_id}/bundle")
def get_bundle(run_id: str, ctx: Ctx, conn: Db) -> JSONResponse:
    rid = known_run(conn, run_id)
    bundle = store.get_bundle(conn, rid, ctx.trust_root().to_json())
    if bundle is None:
        raise errors.not_found("this run has no certificate to bundle")
    return JSONResponse(bundle.model_dump(), headers={
        "Content-Disposition": f'attachment; filename="warden-{str(rid)[:8]}.bundle.json"'})


@router.get("/runs/{run_id}/events")
def get_events(run_id: str, conn: Db, after: Annotated[int, Query(ge=0, le=MAX_SEQ)] = 0,
               limit: Annotated[int, Query(ge=1, le=MAX_EVENTS_PAGE)] = 1000) -> list[EventOut]:
    rid = known_run(conn, run_id)
    return [store.event_out(e) for e in events.backlog(conn, rid, after, limit)]


@router.get("/runs/{run_id}/stream")
def stream_run(run_id: str, ctx: Ctx, conn: Db, after: Annotated[int | None, Query(ge=0, le=MAX_SEQ)] = None,
               last_event_id: Annotated[str | None, Header()] = None) -> StreamingResponse:
    rid = known_run(conn, run_id)
    start = sse.parse_resume(rid, last_event_id, after)
    s = ctx.settings
    ctx.open_stream()

    async def body() -> AsyncIterator[str]:
        try:
            async for chunk in sse.stream(_dsn(ctx), rid, start, poll_s=s.sse_poll_s, keepalive_s=s.sse_keepalive_s):
                yield chunk
        finally:
            ctx.close_stream()

    return StreamingResponse(body(), media_type="text/event-stream", headers=sse.HEADERS)


@router.get("/runs/{run_id}/attempts")
def get_attempts(run_id: str, conn: Db) -> list[AttemptOut]:
    """The escalation timeline: every patch attempt with its diff, assembly, pytest, Witness and strikes."""
    return attempts.build(conn, known_run(conn, run_id))


@router.get("/runs/{run_id}/patches")
def get_patches(run_id: str, conn: Db) -> list[PatchOut]:
    return store.list_patches(conn, known_run(conn, run_id))


@router.get("/runs/{run_id}/transcript")
def get_transcript(run_id: str, conn: Db, patch: Annotated[int | None, Query(ge=1, le=10_000)] = None) -> TranscriptOut:
    found = store.get_transcript(conn, known_run(conn, run_id), patch)
    if found is None:
        raise errors.not_found("this run has no Witness transcript" + ("" if patch is None else f" for patch {patch}"))
    return found


@router.get("/runs/{run_id}/certificate")
def get_certificate(run_id: str, conn: Db) -> CertificateOut:
    found = store.get_certificate(conn, known_run(conn, run_id))
    if found is None:
        raise errors.not_found("this run has no certificate")
    return found


@router.get("/runs/{run_id}/chain")
def get_chain(run_id: str, conn: Db) -> ChainOut:
    return store.get_chain(conn, known_run(conn, run_id))


@router.post("/verify")
def verify_certificate(body: VerifyIn, ctx: Ctx) -> VerifyReportOut:
    diff = None if body.patch_diff is None else body.patch_diff.encode("utf-8", "surrogatepass")
    return certs.run_verify(body.envelope, ctx.trust_root(), transcript=body.transcript, patch_diff=diff)


@router.post("/verify/tamper")
def tamper_certificate(body: TamperIn, ctx: Ctx) -> TamperOut:
    diff = None if body.patch_diff is None else body.patch_diff.encode("utf-8", "surrogatepass")
    return certs.run_tamper(body.envelope, ctx.trust_root(), transcript=body.transcript, target=body.target,
                            offset=body.offset, patch_diff=diff)


@router.get("/trust-root")
def trust_root(ctx: Ctx) -> TrustRootOut:
    return TrustRootOut.model_validate(ctx.trust_root().to_json())


@router.get("/benchmark")
def benchmark(ctx: Ctx) -> JSONResponse:
    path = ctx.settings.scorecard_path
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise errors.not_found("no scorecard yet: bench/results/scorecard.json has not been generated") from exc
    try:
        # validated against the contract, returned as stored: unset optional keys stay absent, extra keys survive
        return JSONResponse(Scorecard.model_validate(json.loads(raw)).model_dump(exclude_unset=True))
    except (ValueError, ValidationError) as exc:
        raise RuntimeError(f"scorecard.json does not match the contract: {str(exc)[:300]}") from exc


@router.get("/benchmark/live-llm")
def benchmark_live_llm(ctx: Ctx) -> JSONResponse:
    """The live LLM generalization sweep (``bench/live_sweep.py``), stored next to the scorecard."""
    path = ctx.settings.scorecard_path.parent / "live_llm_generalization.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise errors.not_found("no live LLM sweep yet: bench/results/live_llm_generalization.json is missing") from exc
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list) or not isinstance(data.get("by_model"),
                                                                                              dict):
        raise RuntimeError("live_llm_generalization.json does not have the sweep shape")
    return JSONResponse(data)


root = APIRouter()


@root.get("/", include_in_schema=False)
def api_root(request: Request, ctx: Ctx) -> Response:
    """A browser that lands on the API is sent to the console; a client asking for JSON gets a map instead."""
    console = ctx.settings.origins()[0]
    if "text/html" in request.headers.get("accept", ""):
        return RedirectResponse(console, status_code=307)
    return JSONResponse({"service": "WARDEN API", "version": _version(), "console": console,
                         "health": "/api/health", "docs": "/docs"})


def create_app(settings: Settings | None = None, *, kernels: KernelSource | None = None,
               trust_root: TrustRoot | None = None) -> FastAPI:
    """Build the app. ``settings`` defaults to the environment; ``kernels`` and ``trust_root`` are test seams."""
    resolved = settings or Settings.from_env()
    ctx = AppCtx(resolved, kernels or DockerKernelSource(), trust_root_override=trust_root)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if resolved.migrate:
            migrate(admin_dsn(), os.environ.get(ENV_APP_PASSWORD, ""))
        if os.environ.get("WARDEN_SANDBOX", "docker").strip().lower() in ("", "docker"):
            # a process-wide warm pool, before any kernel is built. Never implicit on E2B: pooled VMs are billed.
            os.environ.setdefault("WARDEN_WARM_POOL", "1")
        await asyncio.to_thread(scenarios.specs)  # builds every scenario's diffs (git) once, before traffic
        ctx.kernels.start()
        if resolved.workers > 0:
            if not resolved.dsn:
                raise RuntimeError("WARDEN_WORKERS > 0 needs WARDEN_DSN")
            ctx.pool = WorkerPool(resolved.dsn, ctx.kernels, count=resolved.workers, lease_s=resolved.lease_s,
                                  poll_s=resolved.worker_poll_s)
            ctx.pool.start()
        try:
            yield
        finally:
            if ctx.pool is not None:
                ctx.pool.stop()

    app = FastAPI(title="WARDEN", version="1.0.0", lifespan=lifespan)
    app.state.ctx = ctx
    errors.install(app)
    app.add_middleware(errors.BodyLimitMiddleware, max_bytes=errors.MAX_BODY_BYTES)
    app.add_middleware(CORSMiddleware, allow_origins=list(resolved.origins()), allow_methods=["GET", "POST", "OPTIONS"],
                       allow_headers=["*"])
    app.include_router(router)
    app.include_router(root)
    return app


app = create_app()
