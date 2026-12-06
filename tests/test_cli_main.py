"""``warden`` dispatch and ``warden doctor`` (no Docker, no network: every check is stubbed)."""

from __future__ import annotations

import json
import sys

import pytest

from cli import doctor, main


def _entry(monkeypatch: pytest.MonkeyPatch, *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", ["warden", *argv])
    with pytest.raises(SystemExit) as exc:
        main.entry()
    return int(exc.value.code or 0)


def test_help_lists_every_command(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    assert _entry(monkeypatch, "--help") == 0
    out = capsys.readouterr().out
    for cmd in ("up", "doctor", "verify", "token"):
        assert f"\n  {cmd} " in out


def test_unknown_command_is_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _entry(monkeypatch, "frobnicate") == 3
    assert _entry(monkeypatch) == 3


def test_subcommands_receive_their_own_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake(argv: list[str]) -> int:
        seen.append(argv)
        return 0

    monkeypatch.setattr(doctor, "main", fake)
    assert _entry(monkeypatch, "doctor", "--json") == 0
    assert seen == [["--json"]]


def _stub(monkeypatch: pytest.MonkeyPatch, checks: list[doctor.Check]) -> None:
    monkeypatch.setattr(doctor, "run_checks", lambda: checks)
    monkeypatch.setattr("kernel.envfile.load", lambda _p: None)


def test_doctor_passes_with_warnings_and_fails_on_a_required_check(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _stub(monkeypatch, [doctor.Check("docker", "ok", "server 29"), doctor.Check("E2B", "warn", "absent", "add key")])
    assert doctor.main([]) == 0
    assert "ready: run `warden up`" in capsys.readouterr().out
    _stub(monkeypatch, [doctor.Check("postgres", "fail", "not reachable", "docker start warden-pg")])
    assert doctor.main(["--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False and doc["checks"][0]["fix"] == "docker start warden-pg"


def test_a_crashing_check_is_reported_not_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> doctor.Check:
        raise RuntimeError("x")

    monkeypatch.setattr(doctor, "check_python", boom)
    for name in ("check_docker", "check_postgres", "check_node", "check_web", "check_e2b_templates"):
        monkeypatch.setattr(doctor, name, lambda n=name: doctor.Check(n, "ok", "stub"))
    monkeypatch.setattr(doctor, "check_image", lambda role: doctor.Check(role, "ok", "stub"))
    monkeypatch.setattr(doctor, "check_secrets", lambda: [])
    monkeypatch.setattr(doctor, "check_port", lambda port: doctor.Check(str(port), "ok", "stub"))
    checks = doctor.run_checks()
    assert checks[0].level == "fail" and "crashed" in checks[0].detail
    assert all(c.level == "ok" for c in checks[1:])


def test_secrets_are_reported_as_presence_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "s3cret" * 8)
    monkeypatch.setenv("E2B_API_KEY", "e2b_" + "s3cret" * 8)
    text = json.dumps([c.__dict__ for c in doctor.check_secrets()])
    assert "s3cret" not in text and "GROQ_API_KEY" in text and "present" in text
