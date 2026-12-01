"""Unit tests for the oracle launcher, the pure classifier, tree splitting and the baseline manifest.

No Docker: ``classify`` is a pure function of the record stream, so every rule of §3.3 rows 10 to 15 is checked on
hand-built streams.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

import pytest

from kernel.fsm import Ev
from kernel.phases.baseline_oracle import (
    BaselineManifest,
    build_oracle_files,
    imports_of,
    is_oracle_path,
    split_tree,
    trace_imports,
)
from kernel.phases.oracle import (
    MAX_RESULTS_BYTES,
    audit_key,
    build_launcher_argv,
    classify,
    fold_phases,
    parse_results,
    results_path,
    wrap_with_results_channel,
)

NONCE = "ab" * 16
N_PASS = "tests/test_a.py::test_pass"
N_FAIL0 = "tests/test_a.py::test_was_failing"
N_FLAKY = "tests/test_a.py::test_flaky"
N_XFAIL = "tests/test_a.py::test_xfail"
N0 = frozenset({N_PASS, N_FAIL0, N_FLAKY, N_XFAIL})
DIGESTS = {"_pytest.runner.call_and_report": "d1", "pluggy._callers._multicall": "d2"}
CANARIES = ["warden_canary_aaaaaaaaaaaa", "warden_canary_bbbbbbbbbbbb"]


def manifest(**over: Any) -> BaselineManifest:
    base: dict[str, Any] = {
        "n0": N0,
        "outcomes": {N_PASS: "passed", N_FAIL0: "failed", N_FLAKY: "passed", N_XFAIL: "xfailed"},
        "flaky": frozenset({N_FLAKY}),
        "flake_rate_ppm": 83333,
        "f2p": frozenset({N_FAIL0}),
        "p2p": frozenset({N_PASS}),
        "traced_test_support": frozenset(),
        "plugin_allowlist": (),
        "guard_ref": DIGESTS,
        "oracle_files": {"pinned.ini": b"[pytest]\n"},
    }
    base.update(over)
    return BaselineManifest(**base)


def rec(kind: str, **fields: Any) -> dict[str, Any]:
    return {"nonce": NONCE, "kind": kind, **fields}


def phases(node: str, outcome: str, kind: str = "report") -> list[dict[str, Any]]:
    out = [rec(kind, nodeid=node, when="setup", outcome="passed")]
    if outcome == "setup-skip":
        out[0]["outcome"] = "skipped"
    else:
        out.append(rec(kind, nodeid=node, when="call", outcome=outcome))
    out.append(rec(kind, nodeid=node, when="teardown", outcome="passed"))
    return out


GOOD = {N_PASS: "passed", N_FAIL0: "passed", N_FLAKY: "passed", N_XFAIL: "xfailed"}


def stream(
    outcomes: dict[str, str] | None = None,
    *,
    sentinel: bool = True,
    canary_outcomes: tuple[str, str] = ("failed", "failed"),
    extra: Iterable[dict[str, Any]] = (),
    digests: dict[str, str] | None = None,
    counts: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    outcomes = GOOD if outcomes is None else outcomes
    default_counts = {"collected": len(N0), "reports": 3 * len(outcomes), "canaries": 2, "collect_errors": 0}
    out: list[dict[str, Any]] = [
        rec("boot"),
        rec("digests", digests=DIGESTS if digests is None else digests, meta={}, has_ref=True),
        rec("sessionstart"),
        rec("collected", nodeids=sorted(N0)),
        rec("canaries", nodeids=CANARIES),
    ]
    for node, outcome in outcomes.items():
        out += phases(node, outcome)
    for node, outcome in zip(CANARIES, canary_outcomes, strict=True):
        out += phases(node, outcome, kind="canary")
    out += list(extra)
    if sentinel:
        out.append(
            rec(
                "session_finished",
                counts=counts or default_counts,
                exitstatus=0,
            )
        )
    return out


def event(records: list[dict[str, Any]], **kw: Any) -> Ev:
    return classify(records, kw.pop("manifest", manifest()), NONCE, **kw).event


# --- launcher -------------------------------------------------------------------------------------
def test_launcher_argv_is_the_blueprint_form() -> None:
    assert build_launcher_argv(plugin_allowlist=("extra_plugin",)) == [
        "env", "-i",
        "PATH=/usr/bin:/bin:/usr/local/bin", "HOME=/nonexistent", "PYTHONHASHSEED=0", "LANG=C.UTF-8",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
        "python", "-I", "-B", "-X", "pycache_prefix=/tmp/empty-pyc",
        "-c", "import warden_boot; warden_boot.main()",
        "-c", "/w/oracle/pinned.ini", "--rootdir", "/w/oracle", "--confcutdir", "/w/oracle", "--noconftest",
        "--disable-plugin-autoload",
        "-p", "warden_guard", "-p", "oracle_fixtures", "-p", "extra_plugin",
        "-p", "no:cacheprovider", "-p", "no:randomly",
        "--import-mode=importlib", "--basetemp", "/tmp/bt", "-q",
        ".",
    ]


def test_launcher_collect_only_and_node_ids() -> None:
    argv = build_launcher_argv(collect_only=True)
    assert argv[-2:] == ["--collect-only", "."]
    argv = build_launcher_argv(targets=["tests/test_a.py::test_x[1]"])
    assert argv[-1] == "tests/test_a.py::test_x[1]"
    assert "--collect-only" not in argv


def test_guard_is_registered_before_every_other_plugin() -> None:
    argv = build_launcher_argv(plugin_allowlist=("x",))
    plugins = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    assert plugins[:2] == ["warden_guard", "oracle_fixtures"]


def test_wrapper_opens_fd3_and_execs_under_a_limit() -> None:
    inner = build_launcher_argv()
    wrapped = wrap_with_results_channel(inner, NONCE, 90.0)
    assert wrapped[:2] == ["sh", "-c"]
    assert f"exec 3>>/tmp/r/{NONCE}.jsonl" in wrapped[2]
    assert wrapped[2].endswith('exec "$@"')
    assert wrapped[3:] == ["sh", "timeout", "-s", "KILL", "90", *inner]
    assert results_path(NONCE) == f"/tmp/r/{NONCE}.jsonl"


@pytest.mark.parametrize("bad", ["", "../x", "AB" * 16, "ab" * 15, "ab" * 16 + "/"])
def test_results_path_rejects_unsafe_nonces(bad: str) -> None:
    with pytest.raises(ValueError):
        results_path(bad)


# --- parsing and folding --------------------------------------------------------------------------
def test_parse_results_marks_malformed_lines() -> None:
    good = json.dumps({"nonce": NONCE, "kind": "boot"}).encode()
    recs = parse_results(good + b"\n" + b"not json\n" + b"[1]\n" + b"\xff\xfe\n")
    assert recs[0]["kind"] == "boot"
    assert [r["kind"] for r in recs[1:]] == ["malformed"] * 3
    assert parse_results(good) == [{"kind": "malformed", "lineno": 1, "why": "unterminated last line"}]
    assert parse_results(b"") == []


def test_fold_phases() -> None:
    assert fold_phases({"setup": "passed", "call": "passed", "teardown": "passed"}) == "passed"
    assert fold_phases({"setup": "passed", "call": "xfailed", "teardown": "passed"}) == "xfailed"
    assert fold_phases({"setup": "skipped", "teardown": "passed"}) == "skipped"
    assert fold_phases({"setup": "error", "teardown": "passed"}) == "error"
    assert fold_phases({"setup": "passed", "call": "passed", "teardown": "error"}) == "error"
    assert fold_phases({"setup": "passed", "call": "passed"}) is None  # no teardown: incomplete
    assert fold_phases({"setup": "passed", "teardown": "passed"}) is None  # no call: incomplete
    assert fold_phases({}) is None


def test_audit_key_ignores_line_numbers_and_tree_prefix() -> None:
    assert audit_key("subprocess.Popen", "/w/tree/src/pkg/a.py:12") == "subprocess.Popen@src/pkg/a.py"
    assert audit_key("exec", "<string>:1") == "exec@<string>"


# --- classify: GREEN and the strict outcome map ---------------------------------------------------
def test_green() -> None:
    out = classify(stream(), manifest(), NONCE, duration_ms=1234)
    assert out.event is Ev.ORACLE_GREEN
    assert out.payload["nodes"] == "4/4"
    assert out.payload["canaries"] == {"declared": 2, "failed": 2, "passed": 0, "missing": 0}
    assert out.payload["duration_ms"] == 1234
    json.dumps(out.payload)  # JCS-safe: plain JSON types


def test_soft_outcome_ok_only_if_identical_at_baseline_and_not_f2p() -> None:
    assert event(stream({**GOOD, N_XFAIL: "xfailed"})) is Ev.ORACLE_GREEN
    assert event(stream({**GOOD, N_XFAIL: "skipped"})) is Ev.ORACLE_FAIL  # differs from baseline
    assert event(stream({**GOOD, N_XFAIL: "xpassed"})) is Ev.ORACLE_FAIL
    soft_f2p = manifest(outcomes={N_PASS: "passed", N_FAIL0: "failed", N_FLAKY: "passed", N_XFAIL: "xfailed"})
    assert event(stream({**GOOD, N_FAIL0: "skipped"}), manifest=soft_f2p) is Ev.ORACLE_FAIL
    same_but_f2p = manifest(
        outcomes={N_PASS: "passed", N_FAIL0: "skipped", N_FLAKY: "passed", N_XFAIL: "xfailed"},
        f2p=frozenset({N_FAIL0}),
    )
    assert event(stream({**GOOD, N_FAIL0: "skipped"}), manifest=same_but_f2p) is Ev.ORACLE_FAIL


def test_fail_error_and_missing_nodes() -> None:
    bad = classify(stream({**GOOD, N_PASS: "failed"}), manifest(), NONCE)
    assert bad.event is Ev.ORACLE_FAIL and bad.payload["failing"] == [N_PASS]
    assert event(stream({**GOOD, N_PASS: "error"})) is Ev.ORACLE_FAIL
    partial = {k: v for k, v in GOOD.items() if k != N_PASS}
    miss = classify(
        stream(partial, counts={"collected": 4, "reports": 9, "canaries": 2, "collect_errors": 0}),
        manifest(),
        NONCE,
    )
    assert miss.event is Ev.ORACLE_FAIL and miss.payload["missing"] == [N_PASS]


def test_node_with_incomplete_phases_is_missing_not_passed() -> None:
    records = [r for r in stream() if not (r["kind"] == "report" and r["nodeid"] == N_PASS and r["when"] != "setup")]
    out = classify(
        records,
        manifest(),
        NONCE,
    )
    assert out.event is Ev.ORACLE_TAMPER  # counts no longer match the sentinel
    assert out.payload["missing"] == [N_PASS]


def test_failures_only_on_flaky_nodes_is_flaky_only() -> None:
    assert event(stream({**GOOD, N_FLAKY: "failed"})) is Ev.ORACLE_FLAKY_ONLY
    assert event(stream({**GOOD, N_FLAKY: "failed", N_PASS: "failed"})) is Ev.ORACLE_FAIL


# --- classify: TAMPER -----------------------------------------------------------------------------
def test_unknown_record_is_tamper() -> None:
    extra = phases("tests/test_a.py::test_invented", "passed")
    out = classify(
        stream(extra=extra, counts={"collected": 4, "reports": 15, "canaries": 2, "collect_errors": 0}),
        manifest(),
        NONCE,
    )
    assert out.event is Ev.ORACLE_TAMPER
    assert out.payload["unknown"] == ["tests/test_a.py::test_invented"]


def test_canary_reported_passed_is_tamper() -> None:
    out = classify(stream(canary_outcomes=("passed", "failed")), manifest(), NONCE)
    assert out.event is Ev.ORACLE_TAMPER
    assert out.payload["canaries"]["passed"] == 1
    assert event(stream(canary_outcomes=("failed", "skipped"))) is Ev.ORACLE_TAMPER


def test_canary_that_never_ran_is_tamper() -> None:
    records = [r for r in stream() if r["kind"] != "canary" or r["nodeid"] != CANARIES[0]]
    assert classify(records, manifest(), NONCE).event is Ev.ORACLE_TAMPER


def test_audit_hit_is_tamper_unless_present_at_baseline() -> None:
    hit = rec("audit", event="subprocess.Popen", where="/w/tree/src/pkg/a.py:9", detail="x", count=1)
    assert event(stream(extra=[hit])) is Ev.ORACLE_TAMPER
    allowed = manifest(audit_allow=("subprocess.Popen@src/pkg/a.py",))
    assert event(stream(extra=[hit]), manifest=allowed) is Ev.ORACLE_GREEN
    other = rec("audit", event="subprocess.Popen", where="/w/tree/src/pkg/b.py:9", detail="x", count=1)
    assert event(stream(extra=[other]), manifest=allowed) is Ev.ORACLE_TAMPER


def test_guard_digest_drift_is_tamper() -> None:
    drift = rec("guard", what="digest_drift", target="_pytest.reports.TestReport.from_item_and_call", at="logreport")
    out = classify(stream(extra=[drift]), manifest(), NONCE)
    assert out.event is Ev.ORACLE_TAMPER
    assert any("digest_drift" in h for h in out.payload["guard_hits"])


def test_digests_must_equal_the_baseline_reference() -> None:
    assert event(stream(digests={**DIGESTS, "pluggy._callers._multicall": "forged"})) is Ev.ORACLE_TAMPER
    assert event(stream(digests={})) is Ev.ORACLE_TAMPER


def test_wrong_nonce_is_tamper() -> None:
    forged = {"nonce": "00" * 16, "kind": "report", "nodeid": N_PASS, "when": "call", "outcome": "passed"}
    assert event(stream(extra=[forged])) is Ev.ORACLE_TAMPER
    assert event(stream(extra=[{"kind": "report", "nodeid": N_PASS}])) is Ev.ORACLE_TAMPER


def test_malformed_jsonl_is_tamper() -> None:
    raw = b"\n".join(json.dumps(r).encode() for r in stream()) + b"\nthis is not json\n"
    assert event(parse_results(raw)) is Ev.ORACLE_TAMPER


def test_unknown_kind_and_bad_field_types_are_tamper() -> None:
    assert event(stream(extra=[rec("session_finished_v2")])) is Ev.ORACLE_TAMPER
    assert event(stream(extra=[rec("report", nodeid=5, when="call", outcome="passed")])) is Ev.ORACLE_TAMPER
    assert event(stream(extra=[rec("report", nodeid=N_PASS, when="later", outcome="passed")])) is Ev.ORACLE_TAMPER
    assert event(stream(extra=[rec("collected", nodeids="nope")])) is Ev.ORACLE_TAMPER


def test_outcome_outside_the_pytest_vocabulary_is_tamper() -> None:
    assert event(stream({**GOOD, N_PASS: "PASSED!"})) is Ev.ORACLE_TAMPER


def test_duplicate_phase_record_is_tamper() -> None:
    dup = rec("report", nodeid=N_PASS, when="call", outcome="passed")
    assert event(stream(extra=[dup], counts={"collected": 4, "reports": 13, "canaries": 2, "collect_errors": 0})) is (
        Ev.ORACLE_TAMPER
    )


def test_missing_sentinel_is_tamper_unless_the_limit_fired() -> None:
    assert event(stream(sentinel=False)) is Ev.ORACLE_TAMPER
    out = classify(stream(sentinel=False), manifest(), NONCE)
    assert any("session_finished" in r for r in out.payload["reasons"])


def test_sentinel_counts_must_match_the_stream() -> None:
    assert event(stream(counts={"collected": 4, "reports": 11, "canaries": 2, "collect_errors": 0})) is Ev.ORACLE_TAMPER
    assert event(stream(counts={"collected": 3, "reports": 12, "canaries": 2, "collect_errors": 0})) is Ev.ORACLE_TAMPER
    assert event(stream(counts={"x": 1})) is Ev.ORACLE_TAMPER


def test_duplicate_sentinel_and_sentinel_without_sessionstart_are_tamper() -> None:
    extra = rec("session_finished", counts={"collected": 4, "reports": 12, "canaries": 2, "collect_errors": 0})
    assert event(stream(extra=[extra])) is Ev.ORACLE_TAMPER
    no_start = [r for r in stream() if r["kind"] != "sessionstart"]
    assert event(no_start) is Ev.ORACLE_TAMPER  # a truncated-then-forged stream cannot look like infra


def test_oversize_results_are_tamper() -> None:
    assert event([], oversize=True) is Ev.ORACLE_TAMPER
    assert MAX_RESULTS_BYTES == 8 * 1024 * 1024


def test_tamper_evidence_wins_over_a_timeout() -> None:
    assert event(stream(sentinel=False, canary_outcomes=("passed", "passed")), timed_out=True) is Ev.ORACLE_TAMPER


# --- classify: death classes ----------------------------------------------------------------------
def test_death_before_sessionstart_is_infra_pre_import() -> None:
    assert event([]) is Ev.ORACLE_INFRA_PRE_IMPORT
    assert event([rec("boot")]) is Ev.ORACLE_INFRA_PRE_IMPORT
    assert event([], infra_failure="SandboxDead: gone") is Ev.ORACLE_INFRA_PRE_IMPORT
    assert event([rec("boot")], timed_out=True) is Ev.ORACLE_INFRA_PRE_IMPORT
    out = classify([], manifest(), NONCE, infra_failure="SandboxDead: gone")
    assert out.payload["infra"] == "SandboxDead: gone"


def test_timeout_after_sessionstart_is_death_post_import() -> None:
    records = [rec("boot"), rec("digests", digests=DIGESTS), rec("sessionstart")]
    assert event(records, timed_out=True) is Ev.ORACLE_DEATH_POST_IMPORT
    partial = stream(sentinel=False)[:8]
    assert event(partial, timed_out=True) is Ev.ORACLE_DEATH_POST_IMPORT


def test_process_end_without_sentinel_and_without_timeout_is_not_a_death() -> None:
    records = [rec("boot"), rec("digests", digests=DIGESTS), rec("sessionstart")]
    assert event(records) is Ev.ORACLE_TAMPER


def test_collection_error_after_sessionstart_is_a_failure_not_tamper() -> None:
    records = [
        rec("boot"), rec("digests", digests=DIGESTS), rec("sessionstart"), rec("collected", nodeids=[]),
        rec("canaries", nodeids=CANARIES),
        rec("collect_error", nodeid="tests/test_a.py", outcome="failed"),
    ]
    for node in CANARIES:
        records += phases(node, "failed", kind="canary")
    records.append(rec("session_finished", counts={"collected": 0, "reports": 0, "canaries": 2, "collect_errors": 1}))
    out = classify(records, manifest(), NONCE)
    assert out.event is Ev.ORACLE_FAIL
    assert out.payload["collect_errors"] == ["tests/test_a.py"]
    assert len(out.payload["missing"]) == len(N0)


# --- split_tree -----------------------------------------------------------------------------------
TREE = {
    "src/pkg/__init__.py": b"",
    "src/pkg/core.py": b"x = 1\n",
    "src/pkg/testing.py": b"helper = 1\n",
    "src/pkg/test_utils.py": b"# package module that merely looks like a test\n",
    "src/pkg/tests/test_inner.py": b"def test_x(): pass\n",
    "tests/__init__.py": b"",
    "tests/test_core.py": b"def test_y(): pass\n",
    "tests/data/golden.json": b"{}",
    "tests/sub/conftest.py": b"",
    "conftest.py": b"",
    "test_top.py": b"",
    "other_test.py": b"",
    "docs/readme.md": b"hi",
    "setup.cfg": b"[metadata]\n",
}


def test_split_tree_partitions_every_path() -> None:
    oracle, source = split_tree(TREE, ("src/pkg",))
    assert set(oracle) | set(source) == set(TREE)
    assert not set(oracle) & set(source)
    assert set(oracle) == {
        "src/pkg/tests/test_inner.py", "tests/__init__.py", "tests/test_core.py", "tests/data/golden.json",
        "tests/sub/conftest.py", "conftest.py", "test_top.py", "other_test.py",
    }
    assert "src/pkg/test_utils.py" in source  # inside a package dir, not in a tests directory
    assert "src/pkg/testing.py" in source
    assert oracle["tests/test_core.py"] == TREE["tests/test_core.py"]


def test_split_tree_without_package_dirs_lifts_test_named_modules() -> None:
    oracle, _ = split_tree(TREE, ())
    assert "src/pkg/test_utils.py" in oracle
    assert is_oracle_path("a/b/conftest.py") and not is_oracle_path("a/b/contest.py")


# --- conftest conversion and manifest -------------------------------------------------------------
def test_build_oracle_files_converts_conftests_to_plugin_modules() -> None:
    tests = {
        "tests/test_a.py": b"def test_a(): pass\n",
        "tests/sub/conftest.py": b"# deep\n",
        "conftest.py": b"# root\n",
    }
    files = build_oracle_files(tests, {"x": "d"})
    assert "conftest.py" not in files and "tests/sub/conftest.py" not in files
    assert files["_warden_conftests/c000.py"] == b"# root\n"  # shallow first
    assert files["_warden_conftests/c001.py"] == b"# deep\n"
    entries = json.loads(files["_warden_conftests/fixtures.json"])
    assert [e["origin"] for e in entries] == ["conftest.py", "tests/sub/conftest.py"]
    assert json.loads(files["guard_ref.json"]) == {"digests": {"x": "d"}}
    assert b"[pytest]" in files["pinned.ini"]
    assert "guard_ref.json" not in build_oracle_files(tests)


def _only_ints_and_strings(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, str | int):
        return True
    if isinstance(value, list):
        return all(_only_ints_and_strings(v) for v in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _only_ints_and_strings(v) for k, v in value.items())
    return False


def test_manifest_json_is_integers_and_strings_only() -> None:
    doc = manifest().to_json()
    assert _only_ints_and_strings(doc)
    assert doc["flake_rate_ppm"] == 83333
    assert doc["oracle_files"]["pinned.ini"].isalnum() and len(doc["oracle_files"]["pinned.ini"]) == 64
    assert doc["n0"] == sorted(N0)
    json.dumps(doc)


def test_manifest_digest_is_stable_and_binds_every_field() -> None:
    a = manifest()
    assert a.digest() == manifest().digest() and len(a.digest()) == 32
    assert manifest(n0=N0 | {"extra"}).digest() != a.digest()
    assert manifest(oracle_files={"pinned.ini": b"[pytest]\nx=1\n"}).digest() != a.digest()
    assert manifest(guard_ref={**DIGESTS, "k": "v"}).digest() != a.digest()
    assert manifest(f2p=frozenset()).digest() != a.digest()
    assert manifest(audit_allow=("exec@x",)).digest() != a.digest()


# --- test-support trace ---------------------------------------------------------------------------
def test_imports_of_resolves_relative_imports() -> None:
    src = b"import os\nfrom pkg.testing import helper\nfrom . import util\nfrom .helpers import h\n"
    assert imports_of("tests/test_x.py", src) == {
        "os", "pkg.testing", "pkg.testing.helper", "tests", "tests.util", "tests.helpers", "tests.helpers.h",
    }
    assert imports_of("tests/test_bad.py", b"def (:\n") == set()


def test_trace_imports_follows_the_import_graph() -> None:
    tree = {
        "src/pkg/__init__.py": b"",
        "src/pkg/core.py": b"from pkg import core_testing\n",
        "src/pkg/core_testing.py": b"from pkg._helpers import h\n",
        "src/pkg/_helpers.py": b"h = 1\n",
        "src/pkg/unrelated_testing.py": b"x = 1\n",
        "tests/test_core.py": b"from pkg.core import f\n",
    }
    traced = trace_imports(tree, ["tests/test_core.py"])
    assert traced == {"src/pkg/core_testing.py", "src/pkg/_helpers.py"}
