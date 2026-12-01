from __future__ import annotations

import subprocess
import types
from typing import Any

import pytest

from kernel.sandboxes import e2b as e2b_mod
from kernel.sandboxes.base import ImageRef, Phase, SandboxError, validate_dest, validate_tree_path
from kernel.sandboxes.images import ImageConfigError, check_pinned, image_for

DOCKER_REF = "python:3.12-slim"


def _docker_digest() -> str | None:
    try:
        r = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", DOCKER_REF],
                           capture_output=True, timeout=30, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    return r.stdout.decode().strip() if r.returncode == 0 else None


# ---------------------------------------------------------------- pure validation


@pytest.mark.parametrize("bad", ["", "/etc/passwd", "a/../b", "a//b", "./a", "a\\b", "a\x00b", "café.py"])
def test_tree_path_rejects(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_tree_path(bad)


def test_tree_path_accepts() -> None:
    assert validate_tree_path("src/pkg/mod.py") == "src/pkg/mod.py"


@pytest.mark.parametrize("bad", ["/tmp", "/w/../etc", "/w/", "/wx", "w"])
def test_dest_rejects(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_dest(bad)


def test_image_pinning() -> None:
    env = {"WARDEN_ORACLE_IMAGE": "warden-oracle", "WARDEN_ORACLE_DIGEST": "sha256:" + "a" * 64}
    ref = image_for("oracle", env)
    assert ref.digest.endswith("a" * 64)
    with pytest.raises(ImageConfigError):
        image_for("oracle", {"WARDEN_ORACLE_IMAGE": "x", "WARDEN_ORACLE_DIGEST": "latest"})
    with pytest.raises(ImageConfigError):
        image_for("witness", {})
    with pytest.raises(ImageConfigError):
        check_pinned(ref, "sha256:" + "b" * 64)


# ---------------------------------------------------------------- E2B contract (recording SDK double)


class _Exc(Exception):
    pass


class _ExitExc(_Exc):
    def __init__(self, stdout: str, stderr: str, exit_code: int) -> None:
        super().__init__("exit")
        self.stdout, self.stderr, self.exit_code = stdout, stderr, exit_code


class _FakeSbx:
    def __init__(self, kwargs: dict[str, Any]) -> None:
        self.kwargs = kwargs
        self.sandbox_id = "sbx-secret-id-123"
        self.cmds: list[tuple[str, dict[str, Any]]] = []
        self.killed = False
        outer = self

        class _Cmds:
            def run(self, cmd: str, **kw: Any) -> Any:
                outer.cmds.append((cmd, kw))
                if "exit7" in cmd:
                    raise _ExitExc("o", "e", 7)
                return types.SimpleNamespace(stdout="hi", stderr="", exit_code=0)

        class _Files:
            def __init__(self) -> None:
                self.written: list[Any] = []

            def write_files(self, entries: list[Any], user: str) -> None:
                self.written.append((entries, user))

            def write(self, path: str, data: bytes, user: str) -> None:
                self.written.append(([{"path": path, "data": data}], user))

        self.commands = _Cmds()
        self.files = _Files()

    def get_info(self) -> Any:
        return types.SimpleNamespace(template_id="warden-oracle", allow_internet_access=self.kwargs.get(
            "allow_internet_access"))

    def kill(self) -> None:
        self.killed = True


def _fake_sdk(created: list[_FakeSbx]) -> Any:
    def create(**kwargs: Any) -> _FakeSbx:
        s = _FakeSbx(kwargs)
        created.append(s)
        return s

    return types.SimpleNamespace(
        Sandbox=types.SimpleNamespace(create=create),
        CommandExitException=_ExitExc,
        TimeoutException=type("T", (_Exc,), {}),
        SandboxException=_Exc,
    )


@pytest.fixture
def fake_e2b(monkeypatch: pytest.MonkeyPatch) -> list[_FakeSbx]:
    created: list[_FakeSbx] = []
    monkeypatch.setattr(e2b_mod, "_load_sdk", lambda: _fake_sdk(created))
    return created


IMG = ImageRef("oracle", "warden-oracle", "e2b:warden-oracle@b1")


def test_e2b_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("E2B_API_KEY", raising=False)
    with pytest.raises(SandboxError):
        e2b_mod.E2BProvider()


def test_e2b_no_network_and_secure_for_verifier_phases(fake_e2b: list[_FakeSbx]) -> None:
    p = e2b_mod.E2BProvider(api_key="k")
    for phase in (Phase.BASELINE, Phase.ORACLE, Phase.SPECIFICITY, Phase.SUT, Phase.WITNESS):
        p.create(phase, IMG)
    assert all(s.kwargs["secure"] is True for s in fake_e2b)
    assert all(s.kwargs["allow_internet_access"] is False for s in fake_e2b)
    assert all("network" not in s.kwargs for s in fake_e2b)
    assert len({id(s) for s in fake_e2b}) == 5  # a fresh VM per phase


def test_e2b_patch_phase_egress_is_package_index_only(fake_e2b: list[_FakeSbx]) -> None:
    e2b_mod.E2BProvider(api_key="k").create(Phase.PATCH, IMG)
    kw = fake_e2b[0].kwargs
    assert kw["allow_internet_access"] is True
    assert kw["network"] == {"allow_out": ["pypi.org", "files.pythonhosted.org"]}


def test_e2b_template_mismatch_refused(fake_e2b: list[_FakeSbx]) -> None:
    bad = ImageRef("oracle", "warden-oracle", "e2b:other-template@b1")
    with pytest.raises(SandboxError):
        e2b_mod.E2BProvider(api_key="k").create(Phase.ORACLE, bad)
    assert fake_e2b[0].killed


def test_e2b_upload_makes_tree_read_only_and_runs_as_user(fake_e2b: list[_FakeSbx]) -> None:
    box = e2b_mod.E2BProvider(api_key="k").create(Phase.ORACLE, IMG)
    box.upload_tree({"src/p/m.py": b"x = 1\n"}, "/w/tree")
    s = fake_e2b[0]
    assert any("chmod -R a-w,a+rX /w/tree" in c and kw["user"] == "root" for c, kw in s.cmds)
    res = box.run(["python", "-c", "print(1)"], timeout_s=5)
    assert res.exit_code == 0 and s.cmds[-1][1]["user"] == "user"
    assert box.run(["sh", "-c", "exit7"]).exit_code == 7
    assert "sbx-secret-id-123" not in repr(box) and "sbx-secret-id-123" not in box.handle
    with pytest.raises(ValueError):
        box.upload_tree({"../escape.py": b""}, "/w/tree")
    box.kill()
    assert s.killed


# ---------------------------------------------------------------- Docker backend, live


docker_digest = _docker_digest()
needs_docker = pytest.mark.skipif(docker_digest is None, reason=f"docker or {DOCKER_REF} unavailable")


@pytest.fixture(scope="module")
def provider() -> Any:
    from kernel.sandboxes.docker_local import DockerProvider

    return DockerProvider()


@pytest.fixture(scope="module")
def img() -> ImageRef:
    assert docker_digest is not None
    return ImageRef("oracle", DOCKER_REF, docker_digest)


@pytest.mark.docker
@needs_docker
def test_docker_fresh_sandbox_per_phase(provider: Any, img: ImageRef) -> None:
    with provider.create(Phase.ORACLE, img) as a:
        r = a.run(["sh", "-c", "echo planted > /tmp/x && cat /tmp/x"])
        assert r.stdout == b"planted\n"
    with provider.create(Phase.SUT, img) as b:
        r = b.run(["sh", "-c", "test -e /tmp/x && echo leaked || echo clean"])
        assert r.stdout == b"clean\n"


@pytest.mark.docker
@needs_docker
def test_docker_no_network_read_only_tree_and_rootfs(provider: Any, img: ImageRef) -> None:
    with provider.create(Phase.ORACLE, img) as box:
        box.upload_tree({"src/p/m.py": b"VALUE = 41\n"}, "/w/tree")
        code = "import sys; sys.path.insert(0,'/w/tree/src'); import p.m; print(p.m.VALUE)"
        r = box.run(["python", "-I", "-c", code])
        assert r.stdout == b"41\n", r.stderr
        r = box.run(["sh", "-c", "echo 1 >> /w/tree/src/p/m.py; echo rc=$?"])
        assert b"rc=0" not in r.stdout
        r = box.run(["sh", "-c", "touch /usr/lib/evil 2>/dev/null; echo rc=$?"])
        assert b"rc=0" not in r.stdout
        r = box.run(["python", "-c",
                     "import socket\ntry:\n socket.create_connection(('1.1.1.1',80),timeout=3); print('NET')\n"
                     "except OSError: print('NONET')"])
        assert r.stdout.strip() == b"NONET"
        r = box.run(["id", "-u"])
        assert r.stdout.strip() == b"1000"
        r = box.run(["sh", "-c", "cp /bin/true /tmp/t && /tmp/t; echo rc=$?"])
        assert b"rc=0" not in r.stdout  # /tmp is noexec


@pytest.mark.docker
@needs_docker
def test_docker_timeout_kills_sandbox(provider: Any, img: ImageRef) -> None:
    from kernel.sandboxes.base import SandboxDead

    box = provider.create(Phase.SUT, img)
    try:
        r = box.run(["sleep", "30"], timeout_s=2)
        assert r.timed_out
        with pytest.raises(SandboxDead):
            box.run(["true"])
    finally:
        box.kill()


@pytest.mark.docker
@needs_docker
def test_docker_digest_mismatch_refused(provider: Any) -> None:
    with pytest.raises(SandboxError):
        provider.create(Phase.ORACLE, ImageRef("oracle", DOCKER_REF, "sha256:" + "0" * 64))


@pytest.mark.docker
@needs_docker
def test_docker_read_file_cap_and_stdin(provider: Any, img: ImageRef) -> None:
    with provider.create(Phase.SUT, img) as box:
        r = box.run(["python", "-c", "import sys; print(sys.stdin.read().upper())"], stdin=b"abc")
        assert r.stdout == b"ABC\n"
        box.run(["sh", "-c", "head -c 5000 /dev/zero > /tmp/big"])
        assert len(box.read_file("/tmp/big", 6000)) == 5000
        with pytest.raises(SandboxError):
            box.read_file("/tmp/big", 100)
