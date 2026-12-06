"""Bearer-token authentication and the per-token submission rate limit (docs/API.md, "Auth").

Token hashing, lookup and revocation are ``kernel.auth``'s (constant-time compare, only ``sha256(token)`` stored).
This module only extracts the header, applies the policy and rate-limits. A token value is never logged or echoed.
"""

from __future__ import annotations

import ipaddress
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
    """Sliding window of run submissions per key (token name, or client address for anonymous callers), in memory
    (one API process). ``window_s`` defaults to one minute; ``unit`` only words the 429 message."""

    def __init__(self, per_min: int, clock: Callable[[], float] = time.monotonic, *, window_s: float = WINDOW_S,
                 unit: str = "minute", who: str = "token") -> None:
        self.per_min = per_min
        self.window_s = window_s
        self.unit = unit
        self.who = who
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = self._clock()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= self.window_s:
                hits.popleft()
            if len(hits) >= self.per_min:
                retry = math.ceil(self.window_s - (now - hits[0]))
                raise errors.rate_limited(f"at most {self.per_min} runs per {self.unit} per {self.who}", retry)
            hits.append(now)
            if len(self._hits) > 10_000:  # bound memory under address churn: drop keys whose window has emptied
                for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= self.window_s]:
                    del self._hits[k]


def _public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.strip().strip("[]"))
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_unspecified)


def client_key(peer: str | None, xff: str | None, cf: str | None = None, *, trust_proxy: bool) -> str:
    """The rate-limit key for an anonymous caller.

    Without ``trust_proxy`` it is the TCP peer. Behind the production proxies (Render's edge, then the bundled Caddy)
    the peer is always a proxy, so the client is recovered from headers in a way a caller cannot forge:
    ``CF-Connecting-IP`` when present (set by the edge, overwriting any client value), otherwise the **rightmost**
    public address in ``X-Forwarded-For``. Proxies append, so everything left of that entry is caller-supplied.
    """
    if trust_proxy:
        if cf and _public(cf):
            return "ip:" + cf.strip()[:64]
        for hop in reversed((xff or "").split(",")):
            if _public(hop):
                return "ip:" + hop.strip()[:64]
    return "ip:" + (peer or "unknown")
