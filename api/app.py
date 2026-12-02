"""WARDEN HTTP API (contract docs/M4_CONTRACT.md §3.2).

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
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import ValidationError

from api import certs, errors, scenarios, sse, store
from api.kernel_factory import DockerKernelSource, KernelSource
from api.models import (
    CertificateOut,
    ChainOut,
    CreateRun,
    CreateRunResp,
    EventOut,
    Health,
    PatchOut,
    RunDetail,
    RunSummary,
    ScenarioSummary,
    Scorecard,
    TamperIn,
    TamperOut,
    TranscriptOut,
    TrustRootOut,
    VerifyIn,
    VerifyReportOut,
)
from api.scripted_llm import pick_chaos_run_id
from api.settings import Settings
from api.workers import WorkerPool
from kernel import events
from kernel.cert.keys import TrustRoot, TrustRootError, load_trust_root
from kernel.db.conn import Conn, DatabaseError, admin_dsn, connect
from kernel.db.migrate import ENV_APP_PASSWORD, migrate
from kernel.driver import Kernel, TaskError, TaskSpec

log = logging.getLogger(__name__)

MAX_EVENTS_PAGE = 5000


@dataclass
class AppCtx:
    settings: Settings
    kernels: KernelSource
    trust_root_override: TrustRoot | None = None
    pool: WorkerPool | None = None
    _trust_root: TrustRoot | None = field(default=None, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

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
    return Health(ok=db, db=db, docker=ctx.kernels.readiness().docker, workers=workers)


@router.get("/scenarios")
def list_scenarios() -> list[ScenarioSummary]:
    return scenarios.summaries()


def _spec_for(body: CreateRun) -> tuple[TaskSpec, UUID | None]:
    if body.scenario is not None:
        sc = scenarios.BY_ID.get(body.scenario)
        if sc is None:
            raise errors.bad_request(f"unknown scenario {body.scenario[:64]!r}")
        return scenarios.specs()[sc.id], (pick_chaos_run_id(sc.chaos_seed) if sc.chaos_seed else None)
    assert body.custom is not None
    try:
        return scenarios.custom_task_spec(body.custom.repo, body.custom.issue, body.custom.diff), None
    except (ValueError, KeyError, TaskError) as exc:
        raise errors.bad_request(str(exc)[:300]) from exc


@router.post("/runs", status_code=202)
def create_run(body: CreateRun, ctx: Ctx, conn: Db) -> CreateRunResp:
    spec, run_id = _spec_for(body)
    ready = ctx.kernels.readiness()
    if not ready.ready:
        raise errors.unavailable(f"sandboxes are not ready: {ready.detail}")
    if store.active_runs(conn) >= ctx.settings.max_active_runs:
        raise errors.unavailable("too many runs are queued or running; try again shortly")
    try:
        new_id = Kernel(owner="api").submit(conn, spec, run_id=run_id)
    except TaskError as exc:
        raise errors.bad_request(str(exc)[:300]) from exc
    return CreateRunResp(run_id=str(new_id), stream_url=f"/api/runs/{new_id}/stream", console_url=f"/runs/{new_id}")


@router.get("/runs")
def list_runs(conn: Db, limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[RunSummary]:
    return store.list_runs(conn, limit)


@router.get("/runs/{run_id}")
def get_run(run_id: str, conn: Db) -> RunDetail:
    detail = store.get_run_detail(conn, run_uuid(run_id))
    if detail is None:
        raise errors.not_found(f"unknown run {run_id}")
    return detail


@router.get("/runs/{run_id}/events")
def get_events(run_id: str, conn: Db, after: Annotated[int, Query(ge=0)] = 0,
               limit: Annotated[int, Query(ge=1, le=MAX_EVENTS_PAGE)] = 1000) -> list[EventOut]:
    rid = known_run(conn, run_id)
    return [store.event_out(e) for e in events.backlog(conn, rid, after, limit)]


@router.get("/runs/{run_id}/stream")
def stream_run(run_id: str, ctx: Ctx, conn: Db, after: Annotated[int | None, Query(ge=0)] = None,
               last_event_id: Annotated[str | None, Header()] = None) -> StreamingResponse:
    rid = known_run(conn, run_id)
    start = sse.parse_resume(rid, last_event_id, after)
    s = ctx.settings
    body = sse.stream(_dsn(ctx), rid, start, poll_s=s.sse_poll_s, keepalive_s=s.sse_keepalive_s)
    return StreamingResponse(body, media_type="text/event-stream", headers=sse.HEADERS)


@router.get("/runs/{run_id}/patches")
def get_patches(run_id: str, conn: Db) -> list[PatchOut]:
    return store.list_patches(conn, known_run(conn, run_id))


@router.get("/runs/{run_id}/transcript")
def get_transcript(run_id: str, conn: Db, patch: Annotated[int | None, Query(ge=1)] = None) -> TranscriptOut:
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
    return certs.run_tamper(body.envelope, ctx.trust_root(), transcript=body.transcript, target=body.target,
                            offset=body.offset)


@router.get("/trust-root")
def trust_root(ctx: Ctx) -> TrustRootOut:
    return TrustRootOut.model_validate(ctx.trust_root().to_json())


@router.get("/benchmark")
def benchmark(ctx: Ctx) -> Scorecard:
    path = ctx.settings.scorecard_path
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise errors.not_found("no scorecard yet: bench/results/scorecard.json has not been generated") from exc
    try:
        return Scorecard.model_validate(json.loads(raw))
    except (ValueError, ValidationError) as exc:
        raise RuntimeError(f"scorecard.json does not match the contract: {str(exc)[:300]}") from exc


def create_app(settings: Settings | None = None, *, kernels: KernelSource | None = None,
               trust_root: TrustRoot | None = None) -> FastAPI:
    """Build the app. ``settings`` defaults to the environment; ``kernels`` and ``trust_root`` are test seams."""
    resolved = settings or Settings.from_env()
    ctx = AppCtx(resolved, kernels or DockerKernelSource(), trust_root_override=trust_root)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if resolved.migrate:
            migrate(admin_dsn(), os.environ.get(ENV_APP_PASSWORD, ""))
        os.environ.setdefault("WARDEN_WARM_POOL", "1")  # process-wide warm sandbox pool, before any kernel is built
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
    app.add_middleware(CORSMiddleware, allow_origins=[resolved.web_origin], allow_methods=["GET", "POST", "OPTIONS"],
                       allow_headers=["*"])
    app.include_router(router)
    return app


app = create_app()
