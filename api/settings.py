"""Process configuration, read from the environment only (``.env`` is never read or modified here).

* ``WARDEN_DSN``            app-role (warden_app) DSN. Falls back to ``WARDEN_DATABASE_URL`` (the kernel's name).
* ``WARDEN_WORKERS``        worker threads (default 2).
* ``WARDEN_WEB_ORIGIN``     CORS origin(s), comma-separated (default ``http://localhost:3000``).
* ``WARDEN_DB_MIGRATE``     ``1`` runs ``kernel.db.migrate`` at startup (needs ``WARDEN_ADMIN_DATABASE_URL``
                            and ``WARDEN_APP_PASSWORD``).
* ``WARDEN_LEASE_S``        run lease length in seconds (default 120; a heartbeat renews it every third).
* ``WARDEN_AUTH``           ``token`` (default: ``POST /api/runs`` needs a bearer token) or ``off``.
* ``WARDEN_RUNS_PER_MIN``   run submissions per token per minute (default 6).
* ``WARDEN_MAX_ACTIVE_RUNS`` queued + running cap before ``POST /api/runs`` answers 503 (default 20).
* ``WARDEN_ANON_RUNS_PER_MIN`` / ``WARDEN_ANON_RUNS_PER_HOUR``  with ``WARDEN_AUTH=off``: anonymous submissions per
                            client address (defaults 8 and 60), so an open server cannot be flooded by one caller.
* ``WARDEN_TRUST_PROXY``    ``1``: recover the client address from ``CF-Connecting-IP`` / the rightmost public
                            ``X-Forwarded-For`` hop (production image, behind Render's edge;
                            never enable it when clients reach uvicorn directly).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ORIGIN = "http://localhost:3000"


def _auth(value: str | None) -> Literal["token", "off"]:
    if value in (None, "token"):
        return "token"
    if value == "off":
        return "off"
    raise ValueError(f"WARDEN_AUTH must be 'token' or 'off', got {value!r}")


@dataclass(frozen=True)
class Settings:
    dsn: str | None = None
    web_origin: str = DEFAULT_ORIGIN
    workers: int = 2
    migrate: bool = False
    lease_s: float = 120.0
    worker_poll_s: float = 1.0
    sse_poll_s: float = 0.25
    sse_keepalive_s: float = 15.0
    max_active_runs: int = 20
    auth: Literal["token", "off"] = "token"
    runs_per_min: int = 6
    anon_runs_per_min: int = 8
    anon_runs_per_hour: int = 60
    trust_proxy: bool = False
    scorecard_path: Path = REPO_ROOT / "bench" / "results" / "scorecard.json"

    def origins(self) -> tuple[str, ...]:
        """``WARDEN_WEB_ORIGIN`` may list several comma-separated origins (e.g. the hosted console and localhost);
        the first is where a browser landing on the API root is sent."""
        out = tuple(o.strip().rstrip("/") for o in self.web_origin.split(",") if o.strip())
        return out or (DEFAULT_ORIGIN,)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env

        def get(name: str) -> str | None:
            v = e.get(name, "").strip()
            return v or None

        return cls(
            dsn=get("WARDEN_DSN") or get("WARDEN_DATABASE_URL"),
            web_origin=get("WARDEN_WEB_ORIGIN") or DEFAULT_ORIGIN,
            workers=int(get("WARDEN_WORKERS") or 2),
            migrate=get("WARDEN_DB_MIGRATE") == "1",
            lease_s=float(get("WARDEN_LEASE_S") or 120.0),
            max_active_runs=int(get("WARDEN_MAX_ACTIVE_RUNS") or 20),
            auth=_auth(get("WARDEN_AUTH")),
            runs_per_min=int(get("WARDEN_RUNS_PER_MIN") or 6),
            anon_runs_per_min=int(get("WARDEN_ANON_RUNS_PER_MIN") or 8),
            anon_runs_per_hour=int(get("WARDEN_ANON_RUNS_PER_HOUR") or 60),
            trust_proxy=get("WARDEN_TRUST_PROXY") == "1",
        )
