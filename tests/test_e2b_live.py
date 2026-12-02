"""Live E2B adapter checks (``pytest -m e2b``): secure=True VMs, no egress outside phase A, read-only trees,
partial output on timeout, pinning by template id. Records the measured privilege facts."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from kernel import envfile
from kernel.sandboxes.base import ImageRef, Phase, SandboxError
from kernel.sandboxes.e2b import E2BProvider

pytestmark = pytest.mark.e2b
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def prov() -> E2BProvider:
    envfile.load(ROOT / ".env")
    if not os.environ.get("E2B_API_KEY"):
        pytest.fail("E2B_API_KEY missing: e2b tests were requested explicitly")
    return E2BProvider(require_no_sudo=False)  # these tests use the stock base template on purpose


@pytest.fixture(scope="module")
def base(prov: E2BProvider) -> ImageRef:
    return prov.resolve_template("base", "oracle")


def test_tree_is_read_only_and_runs(prov: E2BProvider, base: ImageRef) -> None:
    t0 = time.perf_counter()
    with prov.create(Phase.ORACLE, base) as box:
        created_ms = int((time.perf_counter() - t0) * 1000)
        box.upload_tree({"pkg/__init__.py": b"", "pkg/m.py": b"def f(x):\n    return x + 1\n"}, "/w/tree")
        r = box.run(["python3", "-c", "import sys; sys.path.insert(0, '/w/tree'); import pkg.m; print(pkg.m.f(41))"])
        assert r.exit_code == 0 and r.stdout.strip() == b"42"
        w = box.run(["sh", "-c", "echo x > /w/tree/pkg/m.py"])
        assert w.exit_code != 0  # root-owned, no write bits for the sandbox user
        assert box.read_file("/w/tree/pkg/m.py", 1000).startswith(b"def f")
    print("E2B_CREATE_MS", created_ms)


def test_no_egress_outside_phase_a(prov: E2BProvider, base: ImageRef) -> None:
    probe = ("import urllib.request\ntry:\n    urllib.request.urlopen('https://example.com', timeout=5)\n"
             "    print('OPEN')\nexcept Exception as e:\n    print('BLOCKED', type(e).__name__)\n")
    with prov.create(Phase.ORACLE, base) as box:
        r = box.run(["python3", "-c", probe], timeout_s=30)
    assert r.stdout.startswith(b"BLOCKED"), r.stdout


def test_timeout_keeps_partial_output(prov: E2BProvider, base: ImageRef) -> None:
    with prov.create(Phase.ORACLE, base) as box:
        r = box.run(["python3", "-c", "import sys, time; print('WARDEN-START n1', file=sys.stderr, flush=True); "
                     "time.sleep(60)"], timeout_s=5)
    assert r.timed_out and b"WARDEN-START n1" in r.stderr


def test_pin_mismatch_is_refused(prov: E2BProvider) -> None:
    with pytest.raises(SandboxError, match="template mismatch"):
        prov.create(Phase.ORACLE, ImageRef("oracle", "base", "e2b:not-the-base-template@unversioned"))


def test_base_template_is_refused_for_no_network_phases(base: ImageRef) -> None:
    strict = E2BProvider()  # require_no_sudo=True: the stock template's passwordless sudo is a refusal
    with pytest.raises(SandboxError, match="sudo"):
        strict.create(Phase.SUT, base)


@pytest.mark.parametrize("role", ["oracle", "witness"])
def test_m4_templates_have_no_sudo_and_the_runtime(role: str) -> None:
    import json as _json

    pins = _json.loads((ROOT / "docker" / "e2b_templates.json").read_text(encoding="utf-8"))
    strict = E2BProvider()
    img = strict.resolve_template(pins[role]["alias"], role)
    with strict.create(Phase.WITNESS if role == "witness" else Phase.ORACLE, img) as box:
        res = box.run(["sh", "-c", "id -u; python -c 'import hypothesis; print(hypothesis.__version__)'"],
                      env={}, cwd="/", timeout_s=60)
        mod = "witness_runtime.evaluate" if role == "witness" else "warden_guard"
        imp = box.run(["python", "-c", f"import {mod}"], env={}, cwd="/", timeout_s=60)
    uid, version = res.stdout.decode().split()[:2]
    assert uid != "0" and version == "6.170.15" and imp.exit_code == 0
