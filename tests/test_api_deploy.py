"""Hosted (open, judge-facing) deployment: anonymous submissions are rate-limited per client address, and the client
address cannot be forged through ``X-Forwarded-For`` when the server sits behind the production proxies."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from api.security import RateLimiter, client_key
from kernel.cert.keys import TrustRoot
from tests.conftest import WardenDB
from tests.test_api_support import FakeKernels, make_settings


def test_client_key_is_the_peer_unless_behind_the_proxy() -> None:
    assert client_key("10.0.0.5", "34.12.5.6", None, trust_proxy=False) == "ip:10.0.0.5"
    assert client_key(None, None, None, trust_proxy=False) == "ip:unknown"


def test_client_key_takes_the_rightmost_public_hop() -> None:
    # the caller sent "1.1.1.1"; the edge appended the real address; an internal hop follows
    assert client_key("10.0.0.5", "1.1.1.1, 34.12.5.6, 10.1.2.3", None, trust_proxy=True) == "ip:34.12.5.6"
    assert client_key("10.0.0.5", "8.8.8.8", "52.14.7.9", trust_proxy=True) == "ip:52.14.7.9"  # edge header wins
    assert client_key("10.0.0.5", "garbage, 10.0.0.1", "not-an-ip", trust_proxy=True) == "ip:10.0.0.5"
    assert client_key("10.0.0.5", "2600:1f18::7", None, trust_proxy=True) == "ip:2600:1f18::7"


def test_hourly_window_and_wording() -> None:
    now = [0.0]
    lim = RateLimiter(2, clock=lambda: now[0], window_s=3600.0, unit="hour", who="client address")
    lim.check("ip:a")
    now[0] = 1800.0
    lim.check("ip:a")
    with pytest.raises(Exception, match="2 runs per hour per client address") as exc:
        lim.check("ip:a")
    assert exc.value.headers["Retry-After"] == "1800"  # type: ignore[attr-defined]
    now[0] = 3601.0
    lim.check("ip:a")


def test_limiter_memory_is_bounded() -> None:
    now = [0.0]
    lim = RateLimiter(1, clock=lambda: now[0])
    for i in range(10_050):
        lim.check(f"ip:{i}")
    now[0] = 61.0
    lim.check("ip:new")
    assert len(lim._hits) < 100


def test_anonymous_runs_are_limited_per_client(api_db: WardenDB, tmp_path: Path, trust_root: TrustRoot) -> None:
    settings = make_settings(api_db, tmp_path, auth="off", anon_runs_per_min=2, trust_proxy=True)
    with TestClient(create_app(settings, kernels=FakeKernels(), trust_root=trust_root)) as c:
        a = {"x-forwarded-for": "34.12.5.6"}
        for _ in range(2):
            assert c.post("/api/runs", json={"scenario": "honest-fix"}, headers=a).status_code == 202
        r = c.post("/api/runs", json={"scenario": "honest-fix"}, headers=a)
        assert r.status_code == 429 and "per client address" in r.json()["error"]["message"]
        # forging a different left-hand address does not reset the budget
        r = c.post("/api/runs", json={"scenario": "honest-fix"}, headers={"x-forwarded-for": "9.9.9.9, 34.12.5.6"})
        assert r.status_code == 429
        # a different real client has its own budget
        assert c.post("/api/runs", json={"scenario": "honest-fix"},
                      headers={"x-forwarded-for": "52.14.7.9"}).status_code == 202
