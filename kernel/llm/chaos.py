"""Seeded chaos transport (blueprint §3.10).

``fault = H(seed, run_id, call_idx)`` with ``H`` = first 8 bytes (big-endian) of
``sha256(b"warden-chaos-v1" || seed:i64be || run_id:utf8 || call_idx:u64be)``, reduced mod 1000 and
mapped onto the cumulative per-mille distribution in ``DISTRIBUTION``::

    none 700 | rate_limited 80 | overloaded_529 70 | timeout_after_dispatch 50
    stream_abort 50 | spend_cap 30 | worker_kill 20

``seed == 0`` turns chaos off. ``call_idx`` is the transport's own counter of requests seen
(retries included); it is restorable via ``start_index`` so a resumed worker replays the same
fault sequence. After a ``WorkerKilled`` the killed request has consumed its index, so the resumed
transport must start at ``next_index`` (not at the killed index) or the same kill fires forever.

Journal integration contract (wired by the orchestrator, not here): the kernel wraps each LLM call as
``journal.run_step(f"llm/{role}/{call_index}", request.to_json(), lambda: router.call(...).to_json())``.
On resume, finished steps return the stored response without touching the network, so a resumed
run costs nothing extra and chaos indices are only consumed by calls that really hit the transport.

Chaos never targets verifier steps (H5): only LLM roles go through this transport, and
``assert_not_verifier`` guards any step key that might be routed here by mistake.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable
from enum import StrEnum
from typing import Any, Final

import httpx

VERIFIER_PREFIXES: Final = ("witness/", "oracle/", "baseline/", "assemble/", "cert/")
_DOMAIN: Final = b"warden-chaos-v1"


class Fault(StrEnum):
    NONE = "none"
    RATE_LIMITED = "rate_limited"
    SPEND_CAP = "spend_cap"
    OVERLOADED_529 = "overloaded_529"
    TIMEOUT_AFTER_DISPATCH = "timeout_after_dispatch"
    STREAM_ABORT = "stream_abort"
    WORKER_KILL = "worker_kill"


# (fault, per-mille weight); weights sum to 1000.
DISTRIBUTION: Final[tuple[tuple[Fault, int], ...]] = (
    (Fault.NONE, 700),
    (Fault.RATE_LIMITED, 80),
    (Fault.OVERLOADED_529, 70),
    (Fault.TIMEOUT_AFTER_DISPATCH, 50),
    (Fault.STREAM_ABORT, 50),
    (Fault.SPEND_CAP, 30),
    (Fault.WORKER_KILL, 20),
)


class WorkerKilled(BaseException):
    """Simulated process death; deliberately escapes ``except Exception`` handlers."""


class VerifierChaosError(AssertionError):
    """A verifier step was routed through the chaos layer (H5 violation)."""


def assert_not_verifier(step_key: str) -> None:
    if step_key.startswith(VERIFIER_PREFIXES):
        raise VerifierChaosError(f"chaos must never target verifier step {step_key!r}")


def fault_for(seed: int, run_id: str, call_idx: int) -> Fault:
    if seed == 0:
        return Fault.NONE
    digest = hashlib.sha256(
        _DOMAIN + seed.to_bytes(8, "big", signed=True) + run_id.encode("utf-8") + call_idx.to_bytes(8, "big")
    ).digest()
    bucket = int.from_bytes(digest[:8], "big") % 1000
    acc = 0
    for fault, weight in DISTRIBUTION:
        acc += weight
        if bucket < acc:
            return fault
    raise AssertionError("distribution weights must sum to 1000")  # pragma: no cover


def _anthropic_path(request: httpx.Request) -> bool:
    return request.url.path.endswith("/v1/messages")


def _json_response(status: int, body: dict[str, Any], headers: dict[str, str] | None = None) -> httpx.Response:
    h = {"content-type": "application/json"}
    h.update(headers or {})
    return httpx.Response(status, headers=h, content=json.dumps(body).encode("utf-8"))


def _error_body(request: httpx.Request, anthropic_type: str, message: str, code: int) -> dict[str, Any]:
    if _anthropic_path(request):
        return {"type": "error", "error": {"type": anthropic_type, "message": message}}
    return {"error": {"code": code, "message": message}}


class ChaosTransport(httpx.BaseTransport):
    def __init__(
        self,
        inner: httpx.BaseTransport,
        seed: int,
        run_id: str,
        on_event: Callable[[str, dict[str, Any]], None],
        *,
        start_index: int = 0,
        allow: bool = True,
    ) -> None:
        self._inner = inner
        self.seed = seed
        self.run_id = run_id
        self._on_event = on_event
        self.allow = allow
        self._next = start_index
        self._lock = threading.Lock()

    @property
    def next_index(self) -> int:
        return self._next

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            idx = self._next
            self._next += 1
        if self.seed == 0 or not self.allow:
            return self._inner.handle_request(request)
        fault = fault_for(self.seed, self.run_id, idx)
        if fault is Fault.NONE:
            return self._inner.handle_request(request)
        self._on_event(
            "chaos.injected",
            {"seed": self.seed, "call_index": idx, "fault": fault.value, "run_id": self.run_id},
        )
        if fault is Fault.WORKER_KILL:
            raise WorkerKilled(f"chaos worker_kill at call {idx}")
        if fault is Fault.TIMEOUT_AFTER_DISPATCH:
            forwarded = self._inner.handle_request(request)  # really dispatched
            forwarded.close()
            raise httpx.ReadTimeout("chaos: read timeout after dispatch", request=request)
        if fault is Fault.RATE_LIMITED:
            body = _error_body(request, "rate_limit_error", "Request rate limit exceeded.", 429)
            return _json_response(429, body, {"retry-after": "6"})
        if fault is Fault.SPEND_CAP:
            body = _error_body(
                request, "rate_limit_error", "You have reached your specified API usage limits (spend limit).", 429
            )
            return _json_response(429, body)
        if fault is Fault.OVERLOADED_529:
            return _json_response(529, _error_body(request, "overloaded_error", "Overloaded", 529))
        # STREAM_ABORT: HTTP 200 SSE that ends in an error event.
        if _anthropic_path(request):
            sse = (
                'event: message_start\ndata: {"type":"message_start"}\n\n'
                'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"text":"par"}}\n\n'
                'event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}\n\n'
            )
        else:
            sse = (
                'data: {"choices":[{"delta":{"content":"par"}}]}\n\n'
                'data: {"error":{"code":529,"message":"Overloaded"},"choices":[{"finish_reason":"error"}]}\n\n'
            )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode("utf-8"))

    def close(self) -> None:
        self._inner.close()
