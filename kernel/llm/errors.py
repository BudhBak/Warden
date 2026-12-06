"""Error classes and response classification for the LLM resilience router (blueprint §3.10)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from enum import StrEnum

import httpx


class ErrorClass(StrEnum):
    RATE_LIMITED = "RATE_LIMITED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    OVERLOADED = "OVERLOADED"
    TIMEOUT_AFTER_DISPATCH = "TIMEOUT_AFTER_DISPATCH"
    STREAM_ABORTED = "STREAM_ABORTED"
    SCHEMA_INVALID = "SCHEMA_INVALID"
    AUTH = "AUTH"
    BAD_REQUEST = "BAD_REQUEST"
    CONNECT_ERROR = "CONNECT_ERROR"


class ConfigError(RuntimeError):
    """Router or provider configuration cannot satisfy a requirement (e.g. no cross-vendor forger)."""


class ProviderResponseError(ValueError):
    """A 2xx response body could not be normalised into an ``LLMResponse``."""


class AllProvidersOpen(RuntimeError):
    """Every provider in a role's chain is OPEN, FORCED_OPEN or terminal. Kernel maps this to FSM row 29."""

    def __init__(self, role: str, reasons: tuple[str, ...] = ()) -> None:
        self.role = role
        self.reasons = reasons
        super().__init__(f"all providers unavailable for role {role!r}: {', '.join(reasons) or 'none configured'}")


_SPEND_MARKERS = (
    "spend limit",
    "spending limit",
    "usage limit",
    "credit",
    "quota",
    "billing",
    "insufficient funds",
    "insufficient_quota",
)
# A 429 asking to wait longer than this is a quota window (e.g. Groq tokens-per-day), not a transient rate
# limit: honouring it would park the run for hours, so it is classified QUOTA_EXHAUSTED and fails over.
MAX_RETRY_AFTER_S = 120.0
_CONNECT_EXC = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.WriteTimeout,
    httpx.UnsupportedProtocol,
)


def retry_after(response: httpx.Response) -> float | None:
    """Seconds from a ``retry-after`` header (delta-seconds form), or None."""
    raw = response.headers.get("retry-after")
    if raw is None:
        return None
    try:
        return max(0.0, float(raw.strip()))
    except ValueError:
        return None


# Free tiers say "wait" in more ways than a delta-seconds header: an HTTP-date header, or Google's
# ``"retryDelay": "23s"`` inside the error body (google.rpc.RetryInfo, which the OpenAI-compatible endpoint relays).
_RETRY_DELAY = re.compile(r'"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"')
# A free-tier 429 whose body names one of these is a daily (or billing) cap: waiting minutes will not help, so it is
# QUOTA_EXHAUSTED and the router fails over. Everything else on a free tier is a per-minute window.
_DAILY_MARKERS = ("per day", "perday", "per_day", "daily", "(tpd)", "(rpd)", "insufficient_quota", "billing",
                  "credit", "spend limit", "spending limit")


def retry_hint(response: httpx.Response, body: bytes | None = None) -> float | None:
    """Seconds to wait from ``retry-after`` (delta-seconds or HTTP-date) or a body ``retryDelay``, else None."""
    ra = retry_after(response)
    if ra is not None:
        return ra
    raw = response.headers.get("retry-after")
    if raw:
        try:
            when: datetime = parsedate_to_datetime(raw)
            sent = response.headers.get("date")
            now: datetime = parsedate_to_datetime(sent) if sent else datetime.now(UTC)
            wait: float = (when - now).total_seconds()
            return max(0.0, wait)
        except (TypeError, ValueError, IndexError):
            pass
    data = body if body is not None else response.content
    m = _RETRY_DELAY.search(data[:65536].decode("utf-8", "replace"))
    return float(m.group(1)) if m else None


def _is_daily_cap(body: bytes) -> bool:
    text = body.decode("utf-8", "replace").lower()
    return any(m in text for m in _DAILY_MARKERS)


def _is_spend_cap(body: bytes) -> bool:
    text = body.decode("utf-8", "replace").lower()
    return any(m in text for m in _SPEND_MARKERS)


def _sse_error(body: bytes) -> bool:
    for raw in body.decode("utf-8", "replace").splitlines():
        line = raw.strip()
        if line == "event: error":
            return True
        if line.startswith("data:"):
            try:
                obj = json.loads(line[5:].strip())
            except ValueError:
                continue
            if isinstance(obj, dict) and ("error" in obj or obj.get("type") == "error"):
                return True
    return False


def _json_error_status(body: bytes) -> int | None:
    """OpenRouter sometimes returns HTTP 200 with a top-level error object."""
    try:
        obj = json.loads(body)
    except ValueError:
        return None
    if not isinstance(obj, dict) or "error" not in obj or "choices" in obj or "content" in obj:
        return None
    err = obj["error"]
    code = err.get("code") if isinstance(err, dict) else None
    return code if isinstance(code, int) and 400 <= code < 600 else 500


def _json_error_code(body: bytes) -> str | None:
    try:
        obj = json.loads(body)
    except ValueError:
        return None
    err = obj.get("error") if isinstance(obj, dict) else None
    code = err.get("code") if isinstance(err, dict) else None
    return code if isinstance(code, str) else None


# Vendor codes meaning "the model's output failed the enforced response schema": a property of the sampled
# output, not of the request, so it is SCHEMA_INVALID (one retry on the same provider, then failover).
_SCHEMA_CODES = frozenset({"json_validate_failed"})


def _from_status(status: int, headers: httpx.Headers, body: bytes, ra: float | None,
                 free_tier: bool = False) -> ErrorClass:
    if status in (401, 403):
        return ErrorClass.AUTH
    if status == 400 and _json_error_code(body) in _SCHEMA_CODES:
        return ErrorClass.SCHEMA_INVALID
    terminal = headers.get("x-should-retry", "").strip().lower() == "false"
    if status == 429 and free_tier:
        # Free tiers often send 429 with no Retry-After, and Google words a per-minute window as "quota", so neither
        # means "out of money" here. Only a named daily cap or a wait longer than MAX_RETRY_AFTER_S does.
        if terminal or _is_daily_cap(body) or (ra is not None and ra > MAX_RETRY_AFTER_S):
            return ErrorClass.QUOTA_EXHAUSTED
        return ErrorClass.RATE_LIMITED
    if status in (402, 429):
        if status == 402 or terminal or ra is None or _is_spend_cap(body) or ra > MAX_RETRY_AFTER_S:
            return ErrorClass.QUOTA_EXHAUSTED
        return ErrorClass.RATE_LIMITED
    if status == 498:  # Groq: flex-tier capacity exceeded (non-standard code)
        return ErrorClass.OVERLOADED
    if terminal:
        return ErrorClass.BAD_REQUEST
    if status >= 500 or status in (408, 409):
        return ErrorClass.OVERLOADED
    return ErrorClass.BAD_REQUEST


def classify(response_or_exc: httpx.Response | BaseException, *, body: bytes | None = None,
             free_tier: bool = False) -> ErrorClass | None:
    """Map a response or transport exception to an ``ErrorClass``; None means success.

    ``free_tier`` (a paced provider, ``Provider.free_tier``) reads a 429 as a per-minute window unless its body names
    a daily cap, and takes the wait from any retry hint (:func:`retry_hint`), not only a delta-seconds header."""
    if isinstance(response_or_exc, BaseException):
        exc = response_or_exc
        if isinstance(exc, httpx.ReadTimeout):
            return ErrorClass.TIMEOUT_AFTER_DISPATCH
        if isinstance(exc, _CONNECT_EXC):
            return ErrorClass.CONNECT_ERROR
        if isinstance(exc, httpx.ReadError | httpx.RemoteProtocolError):
            return ErrorClass.TIMEOUT_AFTER_DISPATCH
        if isinstance(exc, httpx.TransportError):
            return ErrorClass.CONNECT_ERROR
        return None
    resp = response_or_exc
    data = body if body is not None else resp.content
    status = resp.status_code
    if 200 <= status < 300:
        if "text/event-stream" in resp.headers.get("content-type", "") and _sse_error(data):
            return ErrorClass.STREAM_ABORTED
        inner = _json_error_status(data)
        if inner is not None:
            return _from_status(inner, resp.headers, data, _hint(resp, data, free_tier), free_tier)
        return None
    return _from_status(status, resp.headers, data, _hint(resp, data, free_tier), free_tier)


def _hint(resp: httpx.Response, data: bytes, free_tier: bool) -> float | None:
    return retry_hint(resp, data) if free_tier else retry_after(resp)
