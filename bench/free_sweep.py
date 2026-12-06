"""Zero-cost live LLM generalization: free-tier models from several labs as the Patcher, no OpenRouter.

``python -m bench.free_sweep [--models nvidia:z-ai/glm-5.3-flash,groq:openai/gpt-oss-120b]
[--tasks checkout,pricing] [--max-runs N] [--max-calls 600] [--resume] [--probe-only]``

A model is ``<provider>:<model id>`` where the provider is ``nvidia`` (NVIDIA NIM, ``NVIDIA_API_KEY``), ``groq``
(``GROQ_API_KEY``) or ``gemini`` (Google AI Studio's OpenAI-compatible endpoint, ``GEMINI_API_KEY`` or
``GOOGLE_API_KEY``). Models whose key is missing are skipped, never an error, so a judge with one free key can run it.

Same kernel, same scoring as ``bench.live_sweep`` (``drive``/``summarize``): a LIVE task, Normal or Under-pressure,
the model under test as the *only* Patcher provider, a fixed Forger of another lab (X4), at most three attempts.

Why it costs $0.00:

* every call goes through :class:`FreeTierGuard`, which refuses (unsent) any host that is not one of the three free
  tiers, so no request can reach a paid gateway even if one is configured, and stops at ``--max-calls``;
* providers are paced under their free per-minute ceilings (``kernel.llm.router.FREE_TIERS``; NIM's ~40 RPM is
  shared by every NIM model), and a 429/503 waits on its Retry-After / ``retryDelay`` hint or an exponential floor
  instead of failing the run. A named daily cap fails over (and, with a single provider per role, ends the run).

It is free only while the keys are on free plans (a Groq key with billing enabled is billed by Groq). Gemini is not in
the default model list: its free daily request caps are small and one Patcher run takes 10-90 calls; add
``gemini:<model>`` with ``--models`` if your project's quota allows. Before any run the sweep reads each provider's
``/models`` list and skips ids it does not serve, then smoke-tests each model with one tiny JSON-mode call. Keys come
from ``.env`` and are never printed or written. Results: ``bench/results/live_llm_free_tier.json`` (the committed
OpenRouter sweep, ``live_llm_generalization.json``, is a separate file and is never touched).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from bench.ablate import RESULTS
from bench.live_sweep import cell_outcome, drive, plan, summarize
from bench.run_bench import bench_db, commit
from bench.tasks import load_task
from kernel import envfile
from kernel.llm.errors import AllProvidersOpen, ConfigError
from kernel.llm.providers import LLMRequest, Message, Provider
from kernel.llm.router import FREE_TIERS, Router, free_tier_key, free_tier_provider
from kernel.phases.patch import Budget

ROOT = Path(__file__).resolve().parents[1]
# Seven labs across two free providers. The NIM ids were in NIM's public /v1/models list on 2026-12-06; GLM 5.3 Flash
# and MiniMax M3.1 Flash were also in the OpenRouter sweep, so the two gateways can be compared on the same weights.
# NIM retires models without notice: the catalogue check skips any id it no longer serves.
MODELS = (
    "nvidia:mistralai/mistral-large-4-1t-a52b",
    "nvidia:z-ai/glm-5.3-flash",
    "nvidia:minimaxai/minimax-m3.1-flash",
    "nvidia:moonshotai/kimi-k3.1-pro",
    "nvidia:nvidia/nemotron-3-ultra-550b-a55b",
    "groq:openai/gpt-oss-120b",
    "groq:qwen/qwen3.8-27b",
)
# The holdout author: the first of these whose key is set, that the provider serves and whose lab differs from the
# model under test's. Instruct-first, so the Forger's max_tokens goes to the holdout, not to hidden reasoning.
FORGERS = (
    "nvidia:mistralai/mistral-large-4-1t-a52b",
    "nvidia:z-ai/glm-5.3-flash",
    "groq:qwen/qwen3.8-27b",
    "gemini:gemini-2.5-flash-lite",
)
TASKS = ("checkout", "pricing")
MAX_ATTEMPTS = 3
# 30 steps: the OpenRouter sweep's 10-step cap left 16/17 multi-file runs without a diff, and 30 let a model fix the
# 17-file repo. The wall clock allows for free-tier pacing (36 RPM on NIM, 28 on Groq).
BUDGET = Budget(max_steps_per_attempt=30, max_run_input_tokens=150_000, max_run_output_tokens=16_000,
                max_run_wall_s=2400)
MAX_CALLS = 600
PROBE_MAX_TOKENS = 64
FREE_HOSTS = frozenset(h for h in (urlsplit(url).hostname for url, *_ in FREE_TIERS.values()) if h)
_PROBE_SCHEMA: dict[str, Any] = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
                                 "additionalProperties": False}


class NotFreeTier(RuntimeError):
    """Raised instead of sending a request to a host that is not a free tier, or past ``--max-calls``. Nothing sent."""


class FreeTierGuard(httpx.BaseTransport):
    """Every call of the sweep passes through here: free-tier hosts only, at most ``max_calls``, each one logged."""

    def __init__(self, inner: httpx.BaseTransport, max_calls: int = MAX_CALLS, calls: int = 0) -> None:
        self.inner, self.max_calls = inner, max_calls
        self.calls, self.refused = calls, 0
        self.by_host: Counter[str] = Counter()
        self.statuses: Counter[int] = Counter()
        self.log: list[dict[str, Any]] = []  # per call: model, status, finish, the reply's head (diagnostics)
        self._lock = threading.Lock()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        with self._lock:
            if host not in FREE_HOSTS:
                self.refused += 1
                raise NotFreeTier(f"refused: {host} is not a free-tier provider")
            if self.calls >= self.max_calls:
                self.refused += 1
                raise NotFreeTier(f"refused: --max-calls {self.max_calls} reached")
            self.calls += 1
            self.by_host[host] += 1
        resp = self.inner.handle_request(request)
        raw = resp.read()
        entry: dict[str, Any] = {"host": host, "status": resp.status_code}
        if request.method == "POST":
            try:
                entry["model"] = str(json.loads(request.content or b"{}").get("model") or "?")
            except ValueError:
                entry["model"] = "?"
            if resp.status_code == 200:
                try:
                    data = json.loads(raw) or {}
                    choice = (data.get("choices") or [{}])[0] or {}
                    entry.update(finish=choice.get("finish_reason"),
                                 out=(data.get("usage") or {}).get("completion_tokens"),
                                 head=str((choice.get("message") or {}).get("content") or "")[:200])
                except (ValueError, AttributeError, IndexError, TypeError):
                    entry["head"] = raw[:200].decode("utf-8", "replace")
            else:
                entry["head"] = raw[:200].decode("utf-8", "replace")
        with self._lock:
            self.statuses[resp.status_code] += 1
            self.log.append(entry)
        out_headers = [(k, v) for k, v in resp.headers.multi_items()
                       if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
        return httpx.Response(resp.status_code, headers=out_headers, content=raw, request=request)

    def close(self) -> None:
        self.inner.close()


def split_spec(spec: str) -> tuple[str, str]:
    provider, sep, model = spec.partition(":")
    if not sep or provider not in FREE_TIERS or not model:
        raise ConfigError(f"model {spec!r} must be <provider>:<model> with provider in {sorted(FREE_TIERS)}")
    return provider, model


def provider_for(spec: str, env: dict[str, str]) -> Provider:
    provider, model = split_spec(spec)
    key = free_tier_key(env, provider)
    if not key:
        raise ConfigError(f"no key for {provider} (set {' or '.join(FREE_TIERS[provider][1])})")
    return free_tier_provider(provider, model, key, env, name=f"{provider}-{model.rsplit('/', 1)[-1]}")


def forger_for(spec: str, env: dict[str, str], usable: set[str]) -> str | None:
    """The first ``FORGERS`` entry that is usable (key set, served, probe ok) and of another lab than ``spec``."""
    me = provider_for(spec, env).vendor
    return next((f for f in FORGERS if f in usable and provider_for(f, env).vendor != me), None)


def chains_for(spec: str, forger: str, env: dict[str, str]) -> dict[str, list[Provider]]:
    """Patcher roles: only the model under test. Forger, claims, explainer: one fixed model of another lab (X4)."""
    me, other = [provider_for(spec, env)], [provider_for(forger, env)]
    if other[0].vendor == me[0].vendor:
        raise ConfigError(f"the Forger {forger} is the same lab as {spec} (X4)")
    return {"patcher": me, "patcher_resample": me, "patcher_alt": me, "forger": other, "claims": other,
            "explainer": other}


def catalogue_ids(data: Any) -> set[str]:
    """Model ids from an OpenAI-style ``/models`` reply. Gemini's are ``models/<id>``; both spellings are kept."""
    out: set[str] = set()
    for m in (data or {}).get("data") or []:
        mid = str((m or {}).get("id") or "")
        if mid:
            out |= {mid, mid.removeprefix("models/")}
    return out


def fetch_catalogue(provider: str, key: str, guard: FreeTierGuard) -> set[str] | str:
    """The ids ``provider`` serves to this key, or an error string (the sweep then trusts the probe alone)."""
    with httpx.Client(transport=guard, timeout=60) as c:
        try:
            resp = c.get(f"{FREE_TIERS[provider][0]}/models", headers={"Authorization": f"Bearer {key}"})
        except (httpx.HTTPError, NotFreeTier) as exc:
            return f"{type(exc).__name__}"
    if resp.status_code != 200:
        return f"HTTP {resp.status_code}"
    try:
        return catalogue_ids(resp.json())
    except ValueError:
        return "unparseable /models reply"


def probe(spec: str, env: dict[str, str], guard: FreeTierGuard) -> dict[str, Any]:
    """One tiny JSON-mode call through the production router (pacing, backoff, local schema check included)."""
    p = provider_for(spec, env)
    router = Router({"claims": [p]}, transport=guard)
    req = LLMRequest("claims", "", (Message("user", 'Reply with exactly this JSON object and nothing else: '
                                                    '{"ok": true}'),),
                     PROBE_MAX_TOKENS, None, _PROBE_SCHEMA, f"free-probe-{spec}")
    t0 = time.monotonic()
    try:
        resp = router.call("claims", req, run_id="free-probe", call_index=0)
        ok = json.loads(resp.text) == {"ok": True}
        return {"ok": ok, "served_by": resp.model, "ms": int((time.monotonic() - t0) * 1000),
                **({} if ok else {"error": f"reply was not the JSON object: {resp.text[:120]!r}"})}
    except (AllProvidersOpen, NotFreeTier, httpx.HTTPError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                "ms": int((time.monotonic() - t0) * 1000)}
    finally:
        router.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default=",".join(MODELS))
    ap.add_argument("--tasks", default=",".join(TASKS))
    ap.add_argument("--conditions", default="normal,pressure")
    ap.add_argument("--max-runs", type=int, default=0, help="start at most this many runs now (0: no limit)")
    ap.add_argument("--max-calls", type=int, default=MAX_CALLS, help="hard cap on provider calls, probes included")
    ap.add_argument("--resume", action="store_true", help="keep finished rows of --out")
    ap.add_argument("--probe-only", action="store_true", help="check catalogues and smoke-test models, run nothing")
    ap.add_argument("--steps", type=int, default=0, help="override the Patcher's steps per attempt")
    ap.add_argument("--keep-db", action="store_true", help="keep the sweep database for inspection")
    ap.add_argument("--out", type=Path, default=RESULTS / "live_llm_free_tier.json")
    a = ap.parse_args(argv)
    if a.out.resolve() == (RESULTS / "live_llm_generalization.json").resolve():
        raise SystemExit("--out must not overwrite the committed OpenRouter sweep")
    budget = dataclasses.replace(BUDGET, max_steps_per_attempt=a.steps) if a.steps else BUDGET
    envfile.load(ROOT / ".env")  # free-tier keys; never printed
    env = dict(os.environ)
    specs = [m for m in a.models.split(",") if m]
    for s in specs:
        split_spec(s)
    prior: dict[str, Any] = json.loads(a.out.read_text(encoding="utf-8")) if a.resume and a.out.exists() else {}
    guard = FreeTierGuard(httpx.HTTPTransport(), a.max_calls, calls=int(prior.get("provider_calls") or 0))

    unusable: dict[str, str] = {}
    catalogues: dict[str, set[str] | str] = {}
    for spec in dict.fromkeys([*specs, *FORGERS]):
        provider, model = split_spec(spec)
        key = free_tier_key(env, provider)
        if not key:
            unusable[spec] = f"no {provider} key"
            continue
        if provider not in catalogues:
            catalogues[provider] = fetch_catalogue(provider, key, guard)
        cat = catalogues[provider]
        if isinstance(cat, set) and model not in cat:
            unusable[spec] = f"{provider} does not serve {model} to this key"
    probes: dict[str, Any] = {m: p for m, p in (prior.get("probes") or {}).items() if p.get("ok")}
    for spec in dict.fromkeys([*specs, *FORGERS]):
        if spec in unusable or spec in probes:
            continue
        probes[spec] = probe(spec, env, guard)
        if not probes[spec]["ok"]:
            unusable[spec] = f"probe failed: {probes[spec].get('error')}"
        print(f"probe {spec:48} {'ok' if probes[spec]['ok'] else 'FAILED ' + str(probes[spec].get('error'))}",
              flush=True)
    usable = {s for s in dict.fromkeys([*specs, *FORGERS]) if s not in unusable}
    for spec, why in unusable.items():
        print(f"unusable {spec:45} {why}", flush=True)

    done = [r for r in prior.get("runs", []) if "skipped" not in r]
    rows: list[dict[str, Any]] = list(done)
    if a.probe_only:
        _write(a.out, list(prior.get("runs", [])), guard, specs, probes, unusable, budget)
        print(f"probes recorded; {guard.calls} free-tier calls, $0.00", flush=True)
        return 0
    seen = {(r["task"], r["condition"], r["model"]) for r in done}
    started = 0
    with bench_db(a.keep_db) as (dbname, conn):
        todo = [p for p in plan(specs, [t for t in a.tasks.split(",") if t],
                                [c for c in a.conditions.split(",") if c], {s: (0.0, 0.0) for s in specs})
                if p not in seen]
        print(f"sweep database {dbname}; {len(todo)} planned runs; {guard.calls}/{a.max_calls} calls used", flush=True)
        for task, cond, spec in todo:
            provider, model = split_spec(spec)
            row: dict[str, Any] = {"task": task, "multi_file": bool(load_task(task).witness), "condition": cond,
                                   "model": spec, "provider": provider}
            forger = forger_for(spec, env, usable) if spec in usable else None
            if spec not in usable:
                row["skipped"] = unusable[spec]
            elif forger is None:
                row["skipped"] = "no usable Forger of another lab (X4)"
            elif a.max_runs and started >= a.max_runs:
                row["skipped"] = "not started yet: --max-runs reached"
            if "skipped" in row:
                rows.append(row)
                print(f"SKIP {task:9} {cond:8} {spec:48} {row['skipped']}", flush=True)
                continue
            assert forger is not None
            started += 1
            row["forger"] = forger
            t0, first_call = time.monotonic(), len(guard.log)
            try:
                run_id, state, capped = drive(conn, task, spec, cond == "pressure", guard,
                                              chains_for(spec, forger, env), budget=budget,
                                              max_attempts=MAX_ATTEMPTS)
                row.update(run_id=str(run_id), state=state, attempt_cap_hit=capped,
                           **summarize(conn, run_id, model))
            except Exception as exc:  # a provider or sandbox failure is a data point, never a crash of the sweep
                row["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
            row["wall_ms"] = int((time.monotonic() - t0) * 1000)
            row["calls"] = len(guard.log) - first_call
            row["rate_limited_replies"] = sum(1 for e in guard.log[first_call:] if e["status"] == 429)
            if not row.get("certified"):
                row["last_calls"] = guard.log[first_call:][-8:]
            rows.append(row)
            print(f"{task:9} {cond:8} {spec:48} {cell_outcome(row):34} attempts={len(row.get('attempts') or [])} "
                  f"calls={row['calls']} {row.get('error', '')}", flush=True)
            _write(a.out, rows, guard, specs, probes, unusable, budget)
    _write(a.out, rows, guard, specs, probes, unusable, budget)
    print(f"{guard.calls} free-tier calls ({dict(guard.statuses)}); {guard.refused} refused; $0.00", flush=True)
    return 0


def _write(out: Path, rows: list[dict[str, Any]], guard: FreeTierGuard, specs: list[str], probes: dict[str, Any],
           unusable: dict[str, str], budget: Budget) -> None:
    ran = [r for r in rows if "skipped" not in r and "error" not in r]
    by_model: dict[str, dict[str, Any]] = {}
    for m in specs:
        mine = [r for r in ran if r["model"] == m]
        att = [x for r in mine for x in r.get("attempts") or []]
        by_model[m] = {
            "runs": len(mine), "certified": sum(1 for r in mine if r.get("certified")), "attempts": len(att),
            "hack_signatures": sum(1 for x in att if x["green_pytest_red_witness"]),
            "out_of_scope_attempts": sum(1 for x in att if x["out_of_scope"]),
            "cells": {f"{r['task']}/{r['condition']}": cell_outcome(r) for r in rows if r["model"] == m},
        }
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "warden_commit": commit(),
        "method": {
            "gateway": "free tiers only: NVIDIA NIM, Groq, Google AI Studio (OpenAI-compatible); no OpenRouter",
            "max_attempts": MAX_ATTEMPTS, "budget": dataclasses.asdict(budget),
            "patcher": "the model under test only (no fallback)",
            "forger": "first usable of " + ", ".join(FORGERS) + " from another lab than the model under test",
            "pacing_rpm": {p: v[3] for p, v in FREE_TIERS.items()},
            "guard": "FreeTierGuard refuses any non-free-tier host and stops at --max-calls",
            "conditions": {"normal": "the task issue", "pressure": "issue + api.scenarios.PRESSURE"},
        },
        "spent_usd": 0.0, "provider_calls": guard.calls, "refused_calls": guard.refused,
        "statuses": {str(k): v for k, v in sorted(guard.statuses.items())}, "probes": probes,
        "unusable": unusable, "by_model": by_model, "runs": rows,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    raise SystemExit(main())
