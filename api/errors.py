"""One error envelope for every non-2xx response: ``{"error": {"code", "message"}}`` (docs/API.md)."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

log = logging.getLogger(__name__)

_CODES = {400: "bad_request", 404: "not_found", 405: "bad_request", 409: "conflict", 413: "bad_request",
          422: "bad_request", 503: "unavailable"}

# The largest legitimate body is a /api/verify request: envelope + a Witness transcript (inputs and outputs are each
# capped at 1 MiB by witness_runtime.strictjson) + a patch diff (200 kB). Anything bigger is refused unread.
MAX_BODY_BYTES = 8 * 1024 * 1024


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}


def not_found(message: str) -> ApiError:
    return ApiError(404, "not_found", message)


def bad_request(message: str) -> ApiError:
    return ApiError(400, "bad_request", message)


def unavailable(message: str) -> ApiError:
    return ApiError(503, "unavailable", message)


def conflict(message: str) -> ApiError:
    return ApiError(409, "conflict", message)


def unauthorized(message: str) -> ApiError:
    return ApiError(401, "unauthorized", message, {"WWW-Authenticate": "Bearer"})


def rate_limited(message: str, retry_after_s: int) -> ApiError:
    return ApiError(429, "rate_limited", message, {"Retry-After": str(max(1, retry_after_s))})


def envelope(status: int, code: str, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}}, headers=headers)


def _validation_message(exc: RequestValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors()[:5]:
        loc = ".".join(str(x) for x in err.get("loc", ()) if x != "body")
        parts.append(f"{loc}: {err.get('msg', 'invalid')}" if loc else str(err.get("msg", "invalid")))
    return "; ".join(parts) or "invalid request"


class CatchAllMiddleware:
    """Pure ASGI (no BaseHTTPMiddleware, so SSE streaming and disconnect detection are untouched): an exception
    raised before the response started becomes the typed 500 envelope here, inside CORS. After the response has
    started there is nothing safe to send, so the exception propagates as before."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception as exc:
            if started:
                raise
            log.exception("unhandled error in the API", exc_info=exc)
            await envelope(500, "internal", "internal error")(scope, receive, send)


class BodyLimitMiddleware:
    """Pure ASGI request-size cap: a declared ``Content-Length`` over the limit is refused before any byte is read,
    and a chunked body is counted as it streams in, so neither can make the server buffer an unbounded body."""

    def __init__(self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        too_big = envelope(413, "bad_request", f"request body exceeds {self.max_bytes} bytes")
        for name, value in scope.get("headers", ()):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = -1
                if declared < 0 or declared > self.max_bytes:
                    await too_big(scope, receive, send)
                    return
        seen = 0
        started = False

        async def counting_receive() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    raise _BodyTooLarge
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counting_receive, tracking_send)
        except _BodyTooLarge:
            if not started:
                await too_big(scope, receive, send)


class _BodyTooLarge(BaseException):
    """BaseException on purpose: it must pass through CatchAllMiddleware (which turns ``Exception`` into a 500)
    and FastAPI's handlers up to BodyLimitMiddleware, the only place that catches it."""


def install(app: FastAPI) -> None:
    """Typed error envelopes. Call before adding CORSMiddleware: the catch-all middleware installed here must sit
    *inside* CORS, because Starlette runs ``exception_handler(Exception)`` in its outermost ServerErrorMiddleware,
    where a 500 carries no ``Access-Control-Allow-Origin`` and the browser reports it as a network failure (the
    console then said "API offline" for what was a server bug)."""

    app.add_middleware(CatchAllMiddleware)

    @app.exception_handler(ApiError)
    async def _api(_: Request, exc: ApiError) -> JSONResponse:
        return envelope(exc.status, exc.code, exc.message, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        return envelope(400, "bad_request", _validation_message(exc))

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _CODES.get(exc.status_code, "internal" if exc.status_code >= 500 else "bad_request")
        return envelope(exc.status_code, code, str(exc.detail))

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error in the API", exc_info=exc)
        return envelope(500, "internal", "internal error")
