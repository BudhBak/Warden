"""The LIVE agent path (M5; docs/API.md): the production ``Router`` over real providers, built per run.

``RouterFactory`` is what ``kernel.driver`` calls once per run per process: a fresh router carries the run's chaos
seed and restored chaos counter, and appends its ``llm.retry`` / ``chaos.injected`` events to the hash-chained log
through ``sink``. Provider chains come from the environment (``kernel.llm.router.default_chains``), which honours
``WARDEN_CLAUDE_CLI=0`` (free tiers only, no Claude CLI email exposure) and drops providers without a
credential.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from uuid import UUID

import httpx

from kernel.driver import RouterFactory
from kernel.llm.errors import ConfigError
from kernel.llm.providers import Provider
from kernel.llm.router import Router, default_chains


def env_chains(env: Mapping[str, str] | None = None) -> dict[str, list[Provider]]:
    """Per-role chains for this process; ``ConfigError`` if no provider is configured."""
    return default_chains(dict(os.environ if env is None else env), claude_exe=shutil.which("claude"))


def live_status(env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    try:
        env_chains(env)
    except ConfigError as exc:
        return False, str(exc)
    return True, "ready"


def live_router_factory(chains: Mapping[str, Sequence[Provider]], *,
                        transport: httpx.BaseTransport | None = None) -> RouterFactory:
    """A ``RouterFactory`` over ``chains``. ``transport`` is a test seam (a ``MockTransport`` instead of HTTP)."""

    def factory(run_id: UUID, seed: int, start: int, sink: Callable[[str, dict[str, Any]], None]) -> Router:
        return Router(chains, transport=transport, on_event=sink, chaos_seed=seed, chaos_start_index=start)

    return factory
