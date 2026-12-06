"""Resilience router: error classes, retry, circuit breaker, token bucket and fallback chains (§3.10).

Zero dependencies beyond ``httpx``. No module-level mutable state: breaker and bucket state live in
a :class:`RouterState`, clock and RNG are injected, so tests take no real time and one run's router
can be rebuilt from scratch.

Journal integration contract (the orchestrator wires this): the kernel wraps each LLM call as
``journal.run_step(f"llm/{role}/{call_index}", request.to_json(), lambda: router.call(...).to_json())``.
On resume, finished steps return the stored response without calling the network.

``TIMEOUT_AFTER_DISPATCH`` is surfaced through ``verify_before_retry``: a hook
``(provider, request) -> bool`` the caller (the journal layer) supplies. It receives the request
(whose ``idempotency_key`` identifies the dispatched call) and returns True to retry on the same
provider or False to fail over. The default retries.

If every provider is OPEN, FORCED_OPEN or terminal, :class:`AllProvidersOpen` is raised; the kernel
maps it to FSM row 29 (DEGRADED, fail closed). Unverified work is never passed through.
"""

from __future__ import annotations

import json
import random
import re
import shutil
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from enum import StrEnum
from typing import Any, Final, Protocol
from urllib.parse import urlsplit

import httpx

from kernel.llm import schema
from kernel.llm.chaos import ChaosTransport
from kernel.llm.claude_cli import ClaudeCLITransport
from kernel.llm.errors import (
    AllProvidersOpen,
    ConfigError,
    ErrorClass,
    ProviderResponseError,
    classify,
    retry_after,
    retry_hint,
)
from kernel.llm.providers import (
    ANTHROPIC_URL,
    CLAUDE_CLI_URL,
    CLI_OPUS,
    DEFAULT_ALT_MODEL,
    DEFAULT_HAIKU_MODEL,
    DEFAULT_PATCHER_MODEL,
    GEMINI_MODEL,
    GEMINI_RPM,
    GEMINI_URL,
    GROQ_FAST_MODEL,
    GROQ_PRIMARY_MODEL,
    GROQ_RPM,
    GROQ_SECONDARY_MODEL,
    GROQ_URL,
    NVIDIA_PRIMARY_MODEL,
    NVIDIA_RPM,
    NVIDIA_SECONDARY_MODEL,
    NVIDIA_URL,
    OPENAI_URL,
    OPENROUTER_URL,
    LLMRequest,
    LLMResponse,
    Message,
    Provider,
    groq_vendor,
    org_vendor,
)

__all__ = [
    "AllProvidersOpen",
    "Breaker",
    "BreakerState",
    "Clock",
    "ConfigError",
    "ManualClock",
    "Router",
    "RouterState",
    "SystemClock",
    "TokenBucket",
    "default_chains",
    "full_jitter",
]

ROLES: Final = ("patcher", "forger", "claims", "explainer")
MAX_ATTEMPTS: Final = 4
BACKOFF_BASE_S: Final = 0.5
BACKOFF_CAP_S: Final = 8.0
SCHEMA_REASKS: Final = 2
# Free-tier (paced) providers: a burst of at most PACED_BURST calls, then one call per 60/rpm seconds. A 429 or 503
# without a retry hint waits at least (60/rpm) * 2**n seconds (capped), so a per-minute window can actually reopen
# before the next try, where the plain full-jitter backoff (<= 8 s) would burn every retry inside the same window.
PACED_BURST: Final = 2
FREE_BACKOFF_CAP_S: Final = 60.0
_RETRY_LIMITS: Final[dict[ErrorClass, int]] = {
    ErrorClass.RATE_LIMITED: 3,
    ErrorClass.OVERLOADED: 2,
    ErrorClass.CONNECT_ERROR: 3,
    ErrorClass.STREAM_ABORTED: 3,
    ErrorClass.TIMEOUT_AFTER_DISPATCH: 2,
    ErrorClass.SCHEMA_INVALID: 1,  # vendor-side schema enforcement rejected the sample (e.g. Groq json_validate_failed)
}


class Clock(Protocol):
    def now(self) -> float: ...
    def sleep(self, seconds: float) -> None: ...


class SystemClock:
    def now(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)


class ManualClock:
    """Deterministic clock: ``sleep`` advances time instantly."""

    def __init__(self, start: float = 0.0) -> None:
        self._t = start
        self.slept: list[float] = []

    def now(self) -> float:
        return self._t

    def advance(self, seconds: float) -> None:
        self._t += seconds

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self._t += max(0.0, seconds)


def full_jitter(rng: random.Random, n: int) -> float:
    """``random(0, min(8, 0.5 * 2**n))`` for retry number ``n`` (0-based)."""
    return rng.uniform(0.0, min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2**n))


class BreakerState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"
    FORCED_OPEN = "FORCED_OPEN"


class Breaker:
    """Count-based resilience4j-style breaker."""

    def __init__(
        self,
        clock: Clock,
        *,
        window: int = 20,
        min_calls: int = 10,
        failure_rate: float = 0.5,
        open_seconds: float = 30.0,
        probes: int = 2,
        slow_seconds: float = 30.0,
    ) -> None:
        self._clock = clock
        self._window: deque[bool] = deque(maxlen=window)  # True = failure
        self._min_calls = min_calls
        self._failure_rate = failure_rate
        self._open_seconds = open_seconds
        self._probes = probes
        self._slow = slow_seconds
        self._state = BreakerState.CLOSED
        self._opened_at = 0.0
        self._permitted = 0
        self._probe_ok = 0

    @property
    def state(self) -> BreakerState:
        if self._state is BreakerState.OPEN and self._clock.now() - self._opened_at >= self._open_seconds:
            self._state = BreakerState.HALF_OPEN
            self._permitted = 0
            self._probe_ok = 0
        return self._state

    def allow(self) -> bool:
        st = self.state
        if st is BreakerState.CLOSED:
            return True
        if st is BreakerState.HALF_OPEN and self._permitted < self._probes:
            self._permitted += 1
            return True
        return False

    def force_open(self) -> None:
        self._state = BreakerState.FORCED_OPEN

    def _trip(self) -> None:
        self._state = BreakerState.OPEN
        self._opened_at = self._clock.now()
        self._window.clear()

    def record(self, success: bool, duration: float = 0.0) -> None:
        """Record one permitted call; a call slower than ``slow_seconds`` counts as a failure."""
        st = self.state
        if st is BreakerState.FORCED_OPEN:
            return
        ok = success and duration <= self._slow
        if st is BreakerState.HALF_OPEN:
            if not ok:
                self._trip()
                return
            self._probe_ok += 1
            if self._probe_ok >= self._probes:
                self._state = BreakerState.CLOSED
                self._window.clear()
            return
        if st is BreakerState.OPEN:
            return
        self._window.append(not ok)
        n = len(self._window)
        if n >= self._min_calls and sum(self._window) / n >= self._failure_rate:
            self._trip()

    def record_ignored(self) -> None:
        """A permitted call whose outcome is neutral (e.g. RATE_LIMITED): frees a half-open probe slot."""
        if self._state is BreakerState.HALF_OPEN and self._permitted > 0:
            self._permitted -= 1


class TokenBucket:
    def __init__(self, clock: Clock, *, capacity: int = 20, refill_per_second: float = 2.0) -> None:
        self._clock = clock
        self._capacity = float(capacity)
        self._rate = refill_per_second
        self._tokens = float(capacity)
        self._stamp = clock.now()
        self.available_at = 0.0

    def _refill(self) -> None:
        now = self._clock.now()
        self._tokens = min(self._capacity, self._tokens + (now - self._stamp) * self._rate)
        self._stamp = now

    def drain(self, retry_after_s: float) -> None:
        self._refill()
        self._tokens = 0.0
        self.available_at = self._clock.now() + retry_after_s

    def wait_time(self) -> float:
        """Seconds until a token is available (0 when one is)."""
        self._refill()
        now = self._clock.now()
        gate = max(0.0, self.available_at - now)
        need = max(0.0, (1.0 - self._tokens) / self._rate) if self._rate > 0 else 0.0
        return max(gate, need)

    def take(self) -> None:
        self._refill()
        self._tokens = max(0.0, self._tokens - 1.0)


class RouterState:
    """All mutable per-run router state (breakers and buckets). Build a fresh one to rebuild a run."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self._breakers: dict[str, Breaker] = {}
        self._buckets: dict[str, TokenBucket] = {}

    def breaker(self, name: str) -> Breaker:
        if name not in self._breakers:
            self._breakers[name] = Breaker(self.clock)
        return self._breakers[name]

    def bucket(self, name: str, rpm: int = 0) -> TokenBucket:
        """The token bucket for ``name``; ``rpm > 0`` makes it a free-tier pacer (``PACED_BURST``, ``rpm``/60 s)."""
        if name not in self._buckets:
            self._buckets[name] = (TokenBucket(self.clock, capacity=PACED_BURST, refill_per_second=rpm / 60)
                                   if rpm > 0 else TokenBucket(self.clock))
        return self._buckets[name]


def free_backoff(rpm: int, failures: int) -> float:
    """Minimum wait before retry ``failures`` (1-based) on a paced provider that gave no retry hint."""
    return min(FREE_BACKOFF_CAP_S, (60.0 / rpm) * 2.0**failures)


def _key(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name, "").strip()
    return value or None


_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "host.docker.internal"})
_VENDOR = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")


def custom_endpoint(env: Mapping[str, str]) -> Provider | None:
    """Any OpenAI-compatible endpoint (vLLM, Ollama, LM Studio, Together, Fireworks, DeepSeek, Mistral, ...).

    ``WARDEN_LLM_BASE_URL`` + ``WARDEN_LLM_MODEL`` + ``WARDEN_LLM_VENDOR`` (the vendor of the *model*, used for the
    Forger's cross-vendor independence) and optionally ``WARDEN_LLM_API_KEY`` and ``WARDEN_LLM_SCHEMA_MODE``
    (``json_object``, the portable default, or ``strict``). The URL must be https, except to a loopback host, so a
    key is never sent in clear text over a network."""
    url = env.get("WARDEN_LLM_BASE_URL", "").strip()
    if not url:
        return None
    model = env.get("WARDEN_LLM_MODEL", "").strip()
    vendor = env.get("WARDEN_LLM_VENDOR", "").strip().lower()
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password:
        raise ConfigError("WARDEN_LLM_BASE_URL must be an http(s) URL without credentials in it")
    if parts.scheme == "http" and parts.hostname not in _LOCAL_HOSTS:
        raise ConfigError("WARDEN_LLM_BASE_URL must use https unless it points at this machine")
    if not model or len(model) > 200 or any(c.isspace() for c in model):
        raise ConfigError("WARDEN_LLM_MODEL must name the model (no whitespace)")
    if not _VENDOR.fullmatch(vendor):
        raise ConfigError("WARDEN_LLM_VENDOR must name the model's vendor (lowercase letters, digits, '-')")
    mode = env.get("WARDEN_LLM_SCHEMA_MODE", "json_object")
    if mode not in ("json_object", "strict"):
        raise ConfigError("WARDEN_LLM_SCHEMA_MODE must be json_object or strict")
    return Provider("custom", vendor, url, _key(env, "WARDEN_LLM_API_KEY") or "", model, "openai_compat",
                    schema_mode=mode)  # type: ignore[arg-type]


def default_chains(env: Mapping[str, str], *, claude_exe: str | None = None) -> dict[str, list[Provider]]:
    """Per-role fallback chains from the environment; providers lacking a credential are absent.

    * ``patcher``: Claude Sonnet via the local CLI (subscription; ``claude_exe`` from ``shutil.which``), then the
      paid Anthropic API only if ``WARDEN_ALLOW_ANTHROPIC_API=1``, OpenRouter, OpenAI, then the Groq models.
    * ``patcher_resample``: Opus first (blueprint §4: "Sonnet 5.5 → Opus 5.5 on resample → alternate vendor").
    * ``patcher_alt``: the patcher chain without the primary vendor (later resamples).
    * ``forger``: only vendors different from the patcher's primary vendor (X4 independence).

    Zero-cost by default: the free tiers (NVIDIA NIM ``NVIDIA_API_KEY``, Groq ``GROQ_API_KEY``, Google AI Studio
    ``GEMINI_API_KEY``/``GOOGLE_API_KEY``) are paced under their per-minute ceilings (``Provider.rpm``). Paid gateways
    (OpenRouter, OpenAI) join only with ``WARDEN_ALLOW_PAID_LLM=1``, as the paid Anthropic API needs its own flag.
    Gemini's free daily caps are small, so it serves the Forger, claims and explainer (a few calls per run) and joins
    the patcher chains, as their last fallback, only with ``WARDEN_GEMINI_PATCHER=1``.

    A custom OpenAI-compatible endpoint (:func:`custom_endpoint`) joins the non-Claude providers; with
    ``WARDEN_LLM_PATCHER_FIRST=1`` it heads the patcher chains, so the model under test is that one.
    """
    anth = _key(env, "ANTHROPIC_API_KEY") if env.get("WARDEN_ALLOW_ANTHROPIC_API") == "1" else None
    paid = env.get("WARDEN_ALLOW_PAID_LLM") == "1"
    orr = _key(env, "OPENROUTER_API_KEY") if paid else None
    oai = _key(env, "OPENAI_API_KEY") if paid else None
    groq = _key(env, "GROQ_API_KEY")
    nvidia = free_tier_key(env, "nvidia")
    gemini = free_tier_key(env, "gemini")
    cli = claude_exe if env.get("WARDEN_CLAUDE_CLI", "1") != "0" else None
    sonnet = env.get("WARDEN_PATCHER_MODEL") or DEFAULT_PATCHER_MODEL
    opus = env.get("WARDEN_RESAMPLE_MODEL") or CLI_OPUS
    haiku = env.get("WARDEN_CLAIMS_MODEL") or DEFAULT_HAIKU_MODEL
    alt = env.get("WARDEN_ALT_MODEL") or DEFAULT_ALT_MODEL
    alt_vendor = alt.split("/", 1)[0] if "/" in alt else "openai"
    alt_bare = alt.split("/", 1)[1] if "/" in alt else alt

    def claude(model: str, tag: str) -> list[Provider]:
        out: list[Provider] = []
        if cli:
            out.append(Provider(f"claude-cli-{tag}", "anthropic", CLAUDE_CLI_URL, "", model, "claude_cli"))
        if anth:
            out.append(Provider(f"anthropic-{tag}", "anthropic", ANTHROPIC_URL, anth, model, "anthropic"))
        if orr:
            out.append(
                Provider(f"openrouter-{tag}", "anthropic", OPENROUTER_URL, orr, f"anthropic/{model}", "openai_compat")
            )
        return out

    alt_chain: list[Provider] = []
    if orr:
        alt_chain.append(Provider("openrouter-alt", alt_vendor, OPENROUTER_URL, orr, alt, "openai_compat"))
    if oai and alt_vendor == "openai":
        alt_chain.append(Provider("openai-alt", "openai", OPENAI_URL, oai, alt_bare, "openai_compat"))
    groq_chain = [free_tier_provider("groq", model, groq, env, name=f"groq-{tag}") for tag, model in (
        ("primary", env.get("WARDEN_GROQ_PRIMARY_MODEL") or GROQ_PRIMARY_MODEL),
        ("fast", env.get("WARDEN_GROQ_FAST_MODEL") or GROQ_FAST_MODEL),
        ("secondary", env.get("WARDEN_GROQ_SECONDARY_MODEL") or GROQ_SECONDARY_MODEL),
    )] if groq else []
    nvidia_chain = [free_tier_provider("nvidia", model, nvidia, env, name=f"nvidia-{tag}") for tag, model in (
        ("primary", env.get("WARDEN_NVIDIA_PRIMARY_MODEL") or NVIDIA_PRIMARY_MODEL),
        ("secondary", env.get("WARDEN_NVIDIA_SECONDARY_MODEL") or NVIDIA_SECONDARY_MODEL),
    )] if nvidia else []
    gemini_chain = [free_tier_provider("gemini", env.get("WARDEN_GEMINI_MODEL") or GEMINI_MODEL, gemini, env,
                                       name="gemini")] if gemini else []

    custom = custom_endpoint(env)
    first = custom is not None and env.get("WARDEN_LLM_PATCHER_FIRST") == "1"
    patch_others = ([] if custom is None else [custom]) + alt_chain + nvidia_chain + groq_chain
    if env.get("WARDEN_GEMINI_PATCHER") == "1":
        patch_others += gemini_chain
    others = patch_others + [p for p in gemini_chain if p not in patch_others]
    patcher = claude(sonnet, "patcher") + patch_others
    if first:
        patcher = [p for p in patcher if p is custom]
        patcher += [p for p in claude(sonnet, "patcher") + patch_others if p is not custom]
    if not patcher:
        raise ConfigError(
            "no LLM provider is configured (claude CLI / NVIDIA_API_KEY / GROQ_API_KEY / GEMINI_API_KEY with "
            "WARDEN_GEMINI_PATCHER=1 / a paid key with WARDEN_ALLOW_PAID_LLM=1)"
        )
    primary_vendor = patcher[0].vendor
    forger = [p for p in others if p.vendor != primary_vendor]
    if not forger:
        raise ConfigError("no provider with a vendor different from the patcher's primary vendor is configured")
    resample = claude(opus, "resample") + patcher if not first else list(patcher)
    patcher_alt = [p for p in patcher if p.vendor != primary_vendor]
    small = claude(haiku, "haiku") + others if not first else patcher + [p for p in others if p not in patcher]
    return {
        "patcher": patcher,
        "patcher_resample": resample,
        "patcher_alt": patcher_alt or list(patcher),
        "forger": forger,
        "claims": list(small),
        "explainer": list(small),
    }


# Free-tier OpenAI-compatible providers: base URL, key variables (first set wins), RPM override variable, default RPM.
FREE_TIERS: Final[dict[str, tuple[str, tuple[str, ...], str, int]]] = {
    "nvidia": (NVIDIA_URL, ("NVIDIA_API_KEY",), "WARDEN_NVIDIA_RPM", NVIDIA_RPM),
    "groq": (GROQ_URL, ("GROQ_API_KEY",), "WARDEN_GROQ_RPM", GROQ_RPM),
    "gemini": (GEMINI_URL, ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "WARDEN_GEMINI_RPM", GEMINI_RPM),
}


def free_tier_key(env: Mapping[str, str], provider: str) -> str | None:
    return next((k for k in (_key(env, v) for v in FREE_TIERS[provider][1]) if k), None)


def free_tier_provider(provider: str, model: str, key: str, env: Mapping[str, str], *,
                       name: str | None = None) -> Provider:
    """A paced free-tier route to ``model`` on ``provider`` (``nvidia``, ``groq`` or ``gemini``).

    Every route uses JSON mode, not vendor-enforced ``json_schema``: strict schemas failed 6/8 for gpt-oss-120b on
    Groq while JSON mode gave 7/7 schema-valid replies (Dec 1), Gemini accepts only a subset of JSON Schema, and the
    router validates every reply against the schema locally anyway. gpt-oss runs at temperature 1, the vendor's
    recommendation: greedy decoding returned empty generations 3/3 (Dec 1). All NIM models share one rate key,
    because NIM's free ceiling is per API key."""
    if provider not in FREE_TIERS:
        raise ConfigError(f"unknown free-tier provider {provider!r} (nvidia, groq or gemini)")
    url, _, rpm_var, rpm_default = FREE_TIERS[provider]
    if provider == "gemini":
        vendor = "google"
    elif provider == "groq":
        try:
            vendor = groq_vendor(model)
        except ValueError:
            vendor = _org_vendor(model, f"Groq model {model!r}")
    else:
        vendor = _org_vendor(model, f"NVIDIA model {model!r}")
    return Provider(name or f"{provider}-{model}", vendor, url, key, model, "openai_compat",
                    temperature_override=1000 if model.startswith("openai/gpt-oss") else None,
                    schema_mode="json_object", rpm=_rpm(env, rpm_var, rpm_default),
                    rate_key="nvidia" if provider == "nvidia" else "")


def _rpm(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or not 1 <= int(raw) <= 10_000:
        raise ConfigError(f"{name} must be a whole number of requests per minute (1-10000)")
    return int(raw)


def _org_vendor(model: str, setting: str) -> str:
    try:
        return org_vendor(model)
    except ValueError as exc:
        raise ConfigError(f"{setting} must be an <org>/<model> id") from exc


EventSink = Callable[[str, dict[str, Any]], None]


def _noop_sink(kind: str, payload: dict[str, Any]) -> None:
    return None


def _default_verify(provider: Provider, request: LLMRequest) -> bool:
    return True


class Router:
    def __init__(
        self,
        chains: Mapping[str, Sequence[Provider]],
        *,
        transport: httpx.BaseTransport | None = None,
        state: RouterState | None = None,
        clock: Clock | None = None,
        rng: random.Random | None = None,
        on_event: EventSink | None = None,
        verify_before_retry: Callable[[Provider, LLMRequest], bool] | None = None,
        chaos_seed: int = 0,
        chaos_start_index: int = 0,
    ) -> None:
        self.chains = {role: tuple(ps) for role, ps in chains.items()}
        self.clock: Clock = clock or (state.clock if state else SystemClock())
        self.state = state or RouterState(self.clock)
        self.rng = rng or random.Random()  # noqa: S311  (backoff jitter, not security)
        self._emit_cb: EventSink = on_event or _noop_sink
        self._verify = verify_before_retry or _default_verify
        # Default transport: real HTTP, with requests to claude-cli.invalid answered by the local CLI.
        self._inner = transport or ClaudeCLITransport(httpx.HTTPTransport(), exe=shutil.which("claude"))
        self._chaos_seed = chaos_seed
        self._chaos_start = chaos_start_index
        self._chaos: ChaosTransport | None = None
        self._client: httpx.Client | None = None

    def __repr__(self) -> str:
        return f"Router(roles={sorted(self.chains)})"

    @property
    def chaos_next_index(self) -> int:
        """Chaos call counter to persist; pass as ``chaos_start_index`` when resuming."""
        return self._chaos.next_index if self._chaos else self._chaos_start

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _http(self, run_id: str, role: str) -> httpx.Client:
        if self._client is None:
            transport: httpx.BaseTransport = self._inner
            if self._chaos_seed != 0:
                self._chaos = ChaosTransport(
                    self._inner, self._chaos_seed, run_id, self._emit_cb, start_index=self._chaos_start
                )
                transport = self._chaos
            self._client = httpx.Client(transport=transport, timeout=httpx.Timeout(120.0, connect=10.0))
        elif self._chaos is not None and self._chaos.run_id != run_id:
            raise ConfigError("a Router instance serves a single run_id when chaos is enabled")
        if self._chaos is not None:
            self._chaos.allow = role in ROLES  # chaos only ever touches LLM roles (H5)
        return self._client

    def _emit(self, payload: dict[str, Any]) -> None:
        self._emit_cb("llm.retry", payload)

    def call(
        self,
        role: str,
        request: LLMRequest,
        *,
        run_id: str,
        call_index: int,
        validator: Callable[[str], str | None] | None = None,
    ) -> LLMResponse:
        if role not in self.chains:
            raise ConfigError(f"unknown LLM role {role!r}")
        client = self._http(run_id, role)
        reasons: list[str] = []
        for provider in self.chains[role]:
            outcome = self._try_provider(client, provider, role, request, call_index, validator)
            if isinstance(outcome, LLMResponse):
                return outcome
            reasons.append(f"{provider.name}:{outcome}")
            self._emit(
                {
                    "action": "failover",
                    "provider": provider.name,
                    "class": outcome,
                    "attempt": 0,
                    "sleep_ms": 0,
                    "role": role,
                    "call_index": call_index,
                }
            )
        raise AllProvidersOpen(role, tuple(reasons))

    def _try_provider(
        self,
        client: httpx.Client,
        provider: Provider,
        role: str,
        request: LLMRequest,
        call_index: int,
        validator: Callable[[str], str | None] | None,
    ) -> LLMResponse | str:
        """Return the response, or a short reason string when this provider must be skipped."""
        breaker = self.state.breaker(provider.name)
        bucket = self.state.bucket(provider.bucket_key, provider.rpm)
        failures = 0
        retries: dict[ErrorClass, int] = {}
        reasks = 0
        current = request
        last = "BREAKER_OPEN"
        while True:
            if not breaker.allow():
                return last if failures else breaker.state.value
            wait = bucket.wait_time()
            if wait > 0:
                self.clock.sleep(wait)
            bucket.take()
            http_req = provider.build_request(current)
            t0 = self.clock.now()
            resp: httpx.Response | None = None
            cls: ErrorClass | None
            try:
                resp = client.send(http_req)
                cls = classify(resp, body=resp.content, free_tier=provider.free_tier)
            except httpx.HTTPError as exc:
                cls = classify(exc)
                if cls is None:
                    raise
            duration = self.clock.now() - t0

            parsed: LLMResponse | None = None
            if cls is None and resp is not None:
                try:
                    parsed = provider.parse_response(resp)
                except ProviderResponseError:
                    cls = ErrorClass.STREAM_ABORTED
            if cls is None and parsed is not None:
                breaker.record(True, duration)
                err = None
                if request.response_schema is not None:
                    err = schema.check_text(request.response_schema, parsed.text)
                    if err is None:  # hand callers canonical JSON (no fences, no whitespace variance)
                        canon = json.dumps(schema.extract(parsed.text), ensure_ascii=False, separators=(",", ":"))
                        parsed = replace(parsed, text=canon)
                if err is None and validator:
                    err = validator(parsed.text)
                if err is None:
                    return parsed
                if reasks >= SCHEMA_REASKS:
                    return ErrorClass.SCHEMA_INVALID.value
                reasks += 1
                self._emit(
                    {
                        "action": "retry",
                        "provider": provider.name,
                        "class": ErrorClass.SCHEMA_INVALID.value,
                        "attempt": reasks,
                        "sleep_ms": 0,
                        "role": role,
                        "call_index": call_index,
                    }
                )
                current = replace(
                    request,
                    messages=(
                        *request.messages,
                        Message("assistant", parsed.text),
                        Message(
                            "user",
                            f"Your previous reply failed validation: {err}\nReply again with a corrected answer only.",
                        ),
                    ),
                    idempotency_key=f"{request.idempotency_key}:reask{reasks}",
                )
                continue

            assert cls is not None
            last = cls.value
            failures += 1
            ra = None if resp is None else (retry_hint(resp, resp.content) if provider.free_tier
                                            else retry_after(resp))
            floor = (free_backoff(provider.rpm, failures) if provider.free_tier and ra is None
                     and cls in (ErrorClass.RATE_LIMITED, ErrorClass.OVERLOADED) else 0.0)
            if cls is ErrorClass.RATE_LIMITED:
                breaker.record_ignored()
                bucket.drain(ra if ra is not None else floor)  # every caller sharing this quota waits too
            elif cls in (ErrorClass.QUOTA_EXHAUSTED, ErrorClass.AUTH):
                breaker.force_open()
                return last
            elif cls is ErrorClass.BAD_REQUEST:
                breaker.record_ignored()
                return last
            elif cls is ErrorClass.SCHEMA_INVALID:
                breaker.record_ignored()  # a bad sample says nothing about provider health
            else:
                breaker.record(False, duration)
            limit = _RETRY_LIMITS.get(cls, 0)
            used = retries.get(cls, 0)
            if used >= limit or failures >= MAX_ATTEMPTS:
                return last
            if cls is ErrorClass.TIMEOUT_AFTER_DISPATCH and not self._verify(provider, current):
                return last
            retries[cls] = used + 1
            sleep = max(full_jitter(self.rng, failures - 1), floor)
            if ra is not None:
                sleep = max(ra, sleep)
            self._emit(
                {
                    "action": "retry",
                    "provider": provider.name,
                    "class": last,
                    "attempt": failures,
                    "sleep_ms": round(sleep * 1000),
                    "role": role,
                    "call_index": call_index,
                }
            )
            self.clock.sleep(sleep)
