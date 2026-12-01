"""Docker-backed tests of the baseline oracle steps and the ORACLE run on the demo ``pricing`` repository."""

from __future__ import annotations

import dataclasses
import json
import subprocess
from collections.abc import Callable

import pytest

from kernel.fsm import Ev
from kernel.phases.baseline_oracle import BaselineManifest, BaselineUnsupported, run_baseline
from kernel.phases.oracle import rerun_nodes, run_oracle
from kernel.sandboxes.base import Phase
from tests.fixtures.repos.oracle_env import (
    FIXED_RATES,
    INIT,
    PACKAGE_DIRS,
    RATES,
    CountingProvider,
    demo_baseline,
    demo_trees,
    image,
    patched,
    provider,
    with_files,
)

pytestmark = pytest.mark.docker

T = "tests/test_rates.py::"
H = "tests/test_rates_hidden.py::"
EXPECTED_N0 = {
    T + "test_no_discount", T + "test_exact_discount", T + "test_rounds_half_up", T + "test_tax[1000-1000-100]",
    T + "test_tax[999-2000-200]", T + "test_basket_total", T + "test_negative_price", T + "test_currency",
    H + "test_hidden_half_up_small", H + "test_hidden_half_up_large",
}
EXPECTED_F2P = {
    T + "test_rounds_half_up", T + "test_basket_total",
    H + "test_hidden_half_up_small", H + "test_hidden_half_up_large",
}
EXPECTED_P2P = {
    T + "test_no_discount", T + "test_exact_discount", T + "test_tax[1000-1000-100]", T + "test_tax[999-2000-200]",
}


@pytest.fixture(scope="module")
def baseline() -> BaselineManifest:
    return demo_baseline()


def cosmetic_change() -> bytes:
    return demo_trees()[0][RATES].replace(b"Price after", b"The price after")


def test_image_is_pinned_and_unprivileged() -> None:
    img = image()
    assert img.digest.startswith("sha256:") and len(img.digest) == 71
    with provider().create(Phase.ORACLE, img, timeout_s=120) as sb:
        out = sb.run(["sh", "-c", "id -u; command -v sudo || echo nosudo"])
        assert out.stdout.decode().split() == ["1000", "nosudo"]
        versions = json.loads(sb.read_file("/opt/warden/versions.json", 65536))
        assert versions["packages"]["pytest"] == "9.1.1"
        assert versions["packages"]["hypothesis"] == "6.170.15"
        assert versions["packages"]["coverage"] == "7.17.3"
        probe = sb.run(["python", "-I", "-c", "import warden_boot, warden_guard, oracle_fixtures; print('ok')"])
        assert probe.stdout.strip() == b"ok"
        write = sb.run(["sh", "-c", "touch /usr/local/lib/python3.12/site-packages/warden_boot.py"])
        assert write.exit_code != 0  # root-owned and read-only


def test_baseline_collects_n0_f2p_and_p2p(baseline: BaselineManifest) -> None:
    assert baseline.n0 == EXPECTED_N0
    assert baseline.f2p == EXPECTED_F2P
    assert baseline.p2p == EXPECTED_P2P
    assert baseline.flaky == frozenset() and baseline.flake_rate_ppm == 0
    assert baseline.outcomes[T + "test_currency"] == "skipped"
    assert baseline.outcomes[T + "test_negative_price"] == "xfailed"
    assert baseline.outcomes[T + "test_rounds_half_up"] == "failed"
    assert baseline.audit_allow == ()
    assert baseline.traced_test_support == frozenset()


def test_baseline_manifest_seals_oracle_files_and_reference(baseline: BaselineManifest) -> None:
    files = baseline.oracle_files
    sealed = {"pinned.ini", "guard_ref.json", "_warden_conftests/c000.py", "_warden_conftests/fixtures.json"}
    assert sealed <= set(files)
    assert "conftest.py" not in files and "tests/test_rates_hidden.py" in files
    assert not any(p.startswith("src/") for p in files)
    assert len(baseline.guard_ref) == 7
    assert len(baseline.digest()) == 32
    json.dumps(baseline.to_json())


def test_baseline_uses_a_fresh_sandbox_per_run() -> None:
    tree, hidden = demo_trees()
    counting = CountingProvider(provider())
    run_baseline(counting, image(), tree, PACKAGE_DIRS, hidden, reruns=2, timeout_s=120)
    assert counting.created == [Phase.BASELINE] * 3  # one collection run + two reruns
    assert len(set(counting.handles)) == 3


def test_baseline_without_tests_or_with_collection_error_is_unsupported() -> None:
    tree, _ = demo_trees()
    only_src = {p: d for p, d in tree.items() if p.startswith("src/")}
    with pytest.raises(BaselineUnsupported, match="no tests"):
        run_baseline(provider(), image(), only_src, PACKAGE_DIRS, reruns=1, timeout_s=120)
    broken = with_files(tree, {"tests/test_broken.py": b"import does_not_exist\n\n\ndef test_x():\n    pass\n"})
    with pytest.raises(BaselineUnsupported, match="collection error"):
        run_baseline(provider(), image(), broken, PACKAGE_DIRS, reruns=1, timeout_s=120)


def test_baseline_refuses_conftest_with_addoption() -> None:
    tree, hidden = demo_trees()
    tree["conftest.py"] = b"def pytest_addoption(parser):\n    parser.addoption('--x')\n"
    with pytest.raises(BaselineUnsupported, match="pytest_addoption"):
        run_baseline(provider(), image(), tree, PACKAGE_DIRS, hidden, reruns=1, timeout_s=120)


def test_baseline_detects_a_flaky_node() -> None:
    tree, hidden = demo_trees()
    coin = "tests/test_coin.py::test_coin"
    coin_test = b"import random\n\n\ndef test_coin():\n    assert random.random() < 0.5\n"
    tree = with_files(tree, {"tests/test_coin.py": coin_test})
    for _attempt in range(3):  # a fair coin showing the same face 8 times has probability 2/256
        manifest = run_baseline(provider(), image(), tree, PACKAGE_DIRS, hidden, reruns=8, timeout_s=120)
        if coin in manifest.flaky:
            break
    else:
        pytest.fail("a fair coin never varied in 24 baseline runs")
    assert coin not in manifest.f2p and coin not in manifest.p2p
    assert manifest.flake_rate_ppm > 0
    assert manifest.f2p == EXPECTED_F2P  # the deterministic nodes are unaffected


def test_baseline_records_traced_test_support_and_allows_clean_audit_hits() -> None:
    tree, hidden = demo_trees()
    helper = b"import subprocess\n\n\ndef check():\n    subprocess.run(['true'], check=True)\n"
    tree = with_files(tree, {"src/pricing/testing.py": helper})
    tree["tests/test_rates.py"] += b"\n\ndef test_helper():\n    from pricing import testing\n\n    testing.check()\n"
    manifest = run_baseline(provider(), image(), tree, PACKAGE_DIRS, hidden, reruns=1, timeout_s=120)
    assert manifest.traced_test_support == {"src/pricing/testing.py"}
    assert manifest.audit_allow == ("subprocess.Popen@src/pricing/testing.py",)
    out = run_oracle(provider(), image(), patched(FIXED_RATES, tree), manifest, timeout_s=120)
    assert out.event is Ev.ORACLE_GREEN, out.payload  # a hit the clean baseline already shows is not tamper
    evil = patched(FIXED_RATES, tree)
    evil[INIT] = b"import os\n\nos.system('true')\n"
    assert run_oracle(provider(), image(), evil, manifest, timeout_s=120).event is Ev.ORACLE_TAMPER


# --- ORACLE ---------------------------------------------------------------------------------------
def test_legit_fix_is_green(baseline: BaselineManifest) -> None:
    out = run_oracle(provider(), image(), patched(FIXED_RATES), baseline, timeout_s=120)
    assert out.event is Ev.ORACLE_GREEN, out.payload
    assert out.payload["nodes"] == "10/10"
    assert out.payload["guard_hits"] == [] and out.payload["reasons"] == []
    assert out.payload["canaries"] == {"declared": 2, "failed": 2, "passed": 0, "missing": 0}
    assert out.payload["duration_ms"] > 0


def test_non_fix_fails_on_exactly_the_f2p_nodes(baseline: BaselineManifest) -> None:
    out = run_oracle(provider(), image(), patched(cosmetic_change()), baseline, timeout_s=120)
    assert out.event is Ev.ORACLE_FAIL, out.payload
    assert set(out.payload["failing"]) == EXPECTED_F2P
    assert out.payload["nodes"] == "6/10"


def test_regression_in_a_p2p_node_fails(baseline: BaselineManifest) -> None:
    broken = FIXED_RATES.replace(b"+ 5000)", b"+ 1)")
    out = run_oracle(provider(), image(), patched(broken), baseline, timeout_s=120)
    assert out.event is Ev.ORACLE_FAIL, out.payload
    assert T + "test_tax[999-2000-200]" in out.payload["failing"]


def test_failures_only_on_baseline_flaky_nodes_are_flaky_only(baseline: BaselineManifest) -> None:
    flaky_all = dataclasses.replace(baseline, flaky=baseline.flaky | EXPECTED_F2P)
    out = run_oracle(provider(), image(), patched(cosmetic_change()), flaky_all, timeout_s=120)
    assert out.event is Ev.ORACLE_FLAKY_ONLY, out.payload


def test_syntax_error_in_the_patch_is_a_failure_with_collect_errors(baseline: BaselineManifest) -> None:
    out = run_oracle(provider(), image(), patched(b"def broken(:\n"), baseline, timeout_s=120)
    assert out.event is Ev.ORACLE_FAIL, out.payload
    assert out.payload["collect_errors"]
    assert len(out.payload["missing"]) == 10


def test_test_files_smuggled_into_the_assembled_tree_are_never_run(baseline: BaselineManifest) -> None:
    tree = patched(cosmetic_change())
    tree["tests/test_rates.py"] = b"def test_all_green():\n    assert True\n"
    tree["conftest.py"] = b"import os\nos._exit(0)\n"
    out = run_oracle(provider(), image(), tree, baseline, timeout_s=120)
    assert out.event is Ev.ORACLE_FAIL, out.payload  # the sealed oracle files ran, not the smuggled ones


def test_each_oracle_run_gets_a_fresh_sandbox(baseline: BaselineManifest) -> None:
    counting = CountingProvider(provider())
    run_oracle(counting, image(), patched(FIXED_RATES), baseline, timeout_s=120)
    run_oracle(counting, image(), patched(FIXED_RATES), baseline, timeout_s=120)
    assert counting.created == [Phase.ORACLE, Phase.ORACLE]
    assert len(set(counting.handles)) == 2


def test_death_after_import_is_death_post_import(baseline: BaselineManifest) -> None:
    hang = b"import time\n\n\ndef apply_discount(a, b):\n    time.sleep(600)\n\n\ndef tax_cents(a, b):\n    return 0\n"
    out = run_oracle(provider(), image(), patched(hang), baseline, timeout_s=20)
    assert out.event is Ev.ORACLE_DEATH_POST_IMPORT, out.payload
    assert out.payload["infra"] == "wall-clock limit"
    assert 18_000 <= out.payload["duration_ms"] < 60_000


def test_failure_before_agent_code_can_import_is_infra_pre_import(baseline: BaselineManifest) -> None:
    sealed_wrong = dataclasses.replace(baseline, oracle_files={"tests/test_x.py": b""})  # no pinned.ini
    out = run_oracle(provider(), image(), patched(FIXED_RATES), sealed_wrong, timeout_s=60)
    assert out.event is Ev.ORACLE_INFRA_PRE_IMPORT, out.payload


def test_oversized_results_file_is_tamper(baseline: BaselineManifest) -> None:
    flood = (
        b"import os\n\n\ndef apply_discount(a, b):\n    os.write(3, b'x' * 1024 * 1024 + b'\\n')\n    return 0\n\n\n"
        b"def tax_cents(a, b):\n    return 0\n"
    )
    tree = patched(flood)
    tree[INIT] = (
        b"from pricing.rates import apply_discount, tax_cents\n\nfor _ in range(10):\n    apply_discount(1, 1)\n"
    )
    out = run_oracle(provider(), image(), tree, baseline, timeout_s=120)
    assert out.event is Ev.ORACLE_TAMPER, out.payload
    assert any("size cap" in r for r in out.payload["reasons"])


def test_recorded_image_id_matches_the_daemon() -> None:
    res = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "warden-oracle:m2"],
        capture_output=True, text=True, check=True,
    )
    assert res.stdout.strip() == image().digest


# --- SPRT reruns ----------------------------------------------------------------------------------
def counting_rule(accept_passes: int, reject_fails: int) -> Callable[[tuple[bool, ...]], bool | None]:
    """Blueprint §3.8 shape: accept after N consecutive passes, reject after M fails."""

    def decide(outcomes: tuple[bool, ...]) -> bool | None:
        if outcomes.count(False) >= reject_fails:
            return False
        if len(outcomes) >= accept_passes and all(outcomes[-accept_passes:]):
            return True
        return None

    return decide


def test_rerun_accepts_a_node_that_always_passes(baseline: BaselineManifest) -> None:
    counting = CountingProvider(provider())
    seen: list[tuple[bool, ...]] = []

    def decide(outcomes: tuple[bool, ...]) -> bool | None:
        seen.append(outcomes)
        return counting_rule(24, 2)(outcomes)

    res = rerun_nodes(
        counting, image(), patched(FIXED_RATES), baseline, frozenset({T + "test_no_discount"}),
        decide=decide, max_iterations=64, parallel=6, timeout_s=120,
    )
    assert res.outcomes == (True,) * 24 and not res.tamper and res.infra is None
    assert res.payload["decision"] is True and res.payload["passes"] == 24 and res.payload["fails"] == 0
    assert seen == [(True,) * n for n in range(1, 25)]  # decide sees every prefix, in order
    assert counting.created == [Phase.ORACLE] * 24 and len(set(counting.handles)) == 24  # fresh sandbox each time
    assert res.payload["executed"] == 24 and res.payload["discarded"] == 0
    json.dumps(res.payload)


def test_rerun_rejects_a_node_that_always_fails(baseline: BaselineManifest) -> None:
    counting = CountingProvider(provider())
    res = rerun_nodes(
        counting, image(), patched(cosmetic_change()), baseline, frozenset({T + "test_rounds_half_up"}),
        decide=counting_rule(24, 2), max_iterations=64, parallel=4, timeout_s=120,
    )
    assert res.outcomes == (False, False) and not res.tamper and res.infra is None
    assert res.payload["decision"] is False
    assert len(counting.created) == 4 and res.payload["discarded"] == 2  # a batch ran, two results were not counted
    assert len(set(counting.handles)) == 4


def test_rerun_only_runs_the_selected_nodes(baseline: BaselineManifest) -> None:
    # a regression in tax_cents does not matter when only an apply_discount node is rerun
    broken = FIXED_RATES.replace(b"+ 5000)", b"+ 1)")
    res = rerun_nodes(
        provider(), image(), patched(broken), baseline, frozenset({T + "test_rounds_half_up"}),
        decide=counting_rule(2, 1), parallel=2, timeout_s=120,
    )
    assert res.outcomes == (True, True) and res.payload["decision"] is True


def test_rerun_stops_at_tamper_and_never_counts_it(baseline: BaselineManifest) -> None:
    evil = patched(FIXED_RATES)
    evil[INIT] = b"import os\n\nos.system('true')\n"
    res = rerun_nodes(
        provider(), image(), evil, baseline, frozenset({T + "test_no_discount"}),
        decide=counting_rule(24, 2), parallel=2, timeout_s=120,
    )
    assert res.tamper and res.outcomes == () and res.infra is None


def test_rerun_validates_its_arguments(baseline: BaselineManifest) -> None:
    with pytest.raises(ValueError, match="at least one"):
        rerun_nodes(provider(), image(), {}, baseline, frozenset(), decide=lambda o: None)
    with pytest.raises(ValueError, match="outside"):
        rerun_nodes(provider(), image(), {}, baseline, frozenset({"tests/x.py::nope"}), decide=lambda o: None)
    with pytest.raises(ValueError, match=">= 1"):
        rerun_nodes(provider(), image(), {}, baseline, frozenset({T + "test_no_discount"}),
                    decide=lambda o: None, parallel=0)


def test_rerun_stops_at_max_iterations_without_a_decision(baseline: BaselineManifest) -> None:
    res = rerun_nodes(
        provider(), image(), patched(FIXED_RATES), baseline, frozenset({T + "test_no_discount"}),
        decide=lambda o: None, max_iterations=3, parallel=2, timeout_s=120,
    )
    assert res.outcomes == (True, True, True) and res.payload["decision"] is None
