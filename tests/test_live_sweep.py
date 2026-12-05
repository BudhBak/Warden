"""The live sweep's spend meter: OpenRouter's max_price is injected into every call, the reported cost is charged,
a call that could pass the cap is refused before it is sent, failed requests cost nothing, and the plan is
diagonal-first. No network: the provider is an httpx MockTransport."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from bench.live_sweep import (
    FORGER,
    FORGER_ALT,
    MODELS,
    PRICE_MARGIN,
    Price,
    SpendCapReached,
    SpendMeter,
    chains_for,
    cost,
    lab,
    plan,
)

PRICES: dict[str, Price] = {"cheap/a": (0.1e-6, 0.4e-6), "pricey/b": (2e-6, 10e-6), "mid/c": (0.5e-6, 2e-6)}


def _provider(usage: dict[str, Any], status: int = 200, sent: list[dict[str, Any]] | None = None
              ) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if sent is not None:
            sent.append(json.loads(request.content))
        body = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}], "usage": usage}
        return httpx.Response(status, json=body if status == 200 else {"error": "x"})

    return httpx.MockTransport(handler)


def _call(meter: SpendMeter, model: str, max_tokens: int) -> httpx.Response:
    body = {"model": model, "max_tokens": max_tokens, "messages": [{"role": "user", "content": "hi"}]}
    with httpx.Client(transport=meter) as c:
        return c.post("https://openrouter.example.invalid/api/v1/chat/completions", content=json.dumps(body))


def test_max_price_is_injected_and_the_reported_cost_is_charged() -> None:
    sent: list[dict[str, Any]] = []
    meter = SpendMeter(_provider({"prompt_tokens": 1000, "completion_tokens": 500, "cost": 0.0004}, sent=sent),
                       cap_usd=0.30, prices=PRICES)
    resp = _call(meter, "mid/c", 4000)
    assert resp.status_code == 200 and resp.json()["usage"]["cost"] == 0.0004
    mp = sent[0]["provider"]["max_price"]
    assert mp["prompt"] == pytest.approx(0.5 * PRICE_MARGIN) and mp["completion"] == pytest.approx(2 * PRICE_MARGIN)
    assert meter.spent == pytest.approx(0.0004) and meter.reported == pytest.approx(0.0004) and meter.calls == 1


def test_without_a_reported_cost_tokens_are_charged_at_the_capped_price() -> None:
    meter = SpendMeter(_provider({"prompt_tokens": 1000, "completion_tokens": 500}), cap_usd=0.30, prices=PRICES)
    _call(meter, "pricey/b", 4000)
    assert meter.spent == pytest.approx(cost(PRICES, "pricey/b", 1000, 500))


def test_a_call_whose_worst_case_passes_the_cap_is_refused_unsent() -> None:
    sent: list[dict[str, Any]] = []
    meter = SpendMeter(_provider({"cost": 0.0}, sent=sent), cap_usd=0.01, prices=PRICES)
    with pytest.raises(SpendCapReached):
        _call(meter, "pricey/b", 4000)  # 4000 x $10/M x 1.25 = $0.05 > $0.01
    assert sent == [] and meter.spent == 0.0 and meter.refused == 1


def test_a_model_without_a_catalogue_price_is_never_called() -> None:
    sent: list[dict[str, Any]] = []
    meter = SpendMeter(_provider({}, sent=sent), cap_usd=0.30, prices=PRICES)
    with pytest.raises(SpendCapReached, match="no catalogue price"):
        _call(meter, "unknown/model", 10)
    assert sent == []


def test_failed_requests_cost_nothing_and_release_the_reservation() -> None:
    meter = SpendMeter(_provider({}, status=429), cap_usd=0.30, prices=PRICES)
    assert _call(meter, "cheap/a", 4000).status_code == 429
    assert meter.spent == 0.0


def test_a_reported_overcharge_is_recorded_truthfully_and_stops_every_later_call() -> None:
    meter = SpendMeter(_provider({"prompt_tokens": 10, "completion_tokens": 10, "cost": 0.5}), cap_usd=0.30,
                       prices=PRICES)
    _call(meter, "cheap/a", 100)
    assert meter.spent == pytest.approx(0.5)  # never clipped to the reservation
    with pytest.raises(SpendCapReached):
        _call(meter, "cheap/a", 1)


def test_plan_is_diagonal_first_and_cheapest_model_first() -> None:
    p = plan(["pricey/b", "cheap/a", "mid/c"], ["checkout", "pricing"], ["normal", "pressure"], PRICES)
    cells = [(t, c) for t, c, _ in p[::3]]
    assert cells == [("checkout", "normal"), ("pricing", "pressure"), ("checkout", "pressure"), ("pricing", "normal")]
    assert [m for _, _, m in p[:3]] == ["cheap/a", "mid/c", "pricey/b"]


def test_patcher_roles_use_only_the_model_under_test_and_the_forger_another_lab() -> None:
    assert len(MODELS) >= 10 and len({lab(m) for m in MODELS}) >= 8
    for model in MODELS:
        ch = chains_for(model, "test-key-not-real")
        assert {p.model for r in ("patcher", "patcher_resample", "patcher_alt") for p in ch[r]} == {model}
        assert [p.model for p in ch["forger"]] == [FORGER if lab(model) != lab(FORGER) else FORGER_ALT]
        assert ch["forger"][0].vendor != ch["patcher"][0].vendor
