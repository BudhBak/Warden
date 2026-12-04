"""Bearer-token authentication and the per-token submission rate limit (docs/API.md, "Auth").

Token hashing, lookup and revocation are ``kernel.auth``'s (constant-time compare, only ``sha256(token)`` stored).
This module only extracts the header, applies the policy and rate-limits. A token value is never logged or echoed.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable

from api import errors
from kernel import auth
from kernel.db.conn import Conn

WINDOW_S = 60.0


def bearer(header: str | None) -> str | None:
    """The token from ``Authorization: Bearer <token>``, or None."""
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    return value.strip() or None if scheme.lower() == "bearer" else None


def authenticate(conn: Conn, header: str | None) -> auth.TokenInfo:
    token = bearer(header)
    if token is None:
        raise errors.unauthorized("missing bearer token: send 'Authorization: Bearer <token>'")
    info = auth.lookup(conn, token)
    if info is None:
        raise errors.unauthorized("invalid or revoked token")
    auth.touch(conn, info.token_id)
    return info


class RateLimiter:
    """Sliding one-minute window of run submissions per token name, in memory (one API process)."""

    def __init__(self, per_min: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.per_min = per_min
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = self._clock()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= WINDOW_S:
                hits.popleft()
            if len(hits) >= self.per_min:
                retry = math.ceil(WINDOW_S - (now - hits[0]))
                raise errors.rate_limited(f"at most {self.per_min} runs per minute per token", retry)
            hits.append(now)
