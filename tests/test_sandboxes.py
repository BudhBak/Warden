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


class _BadArg(_Exc):
    pass


class _Timeout(_Exc):
    pass


class _FakeSbx:
    grants_sudo = False  # the M4 templates strip sudo; the base template grants it

    def __init__(self, kwargs: dict[str, Any]) -> None:
        self.kwargs = kwargs
        self.sandbox_id = "sbx-secret-id-123"
        self.cmds: list[tuple[str, dict[str, Any]]] = []
        self.killed = False
        outer = self

        class _Cmds:
            def run(self, cmd: str, **kw: Any) -> Any:
                if "sudo -n true" in cmd:  # E2BProvider's per-create privilege probe
                    return types.SimpleNamespace(stdout="SUDO_OK" if outer.grants_sudo else "SUDO_DENIED", stderr="",
                                                 exit_code=0)
                outer.cmds.append((cmd, kw))
                if "exit7" in cmd:
                    raise _ExitExc("o", "e", 7)
                if "badarg" in cmd:
                    raise _BadArg("cwd '/nope' does not exist")
                if "stream" in cmd:
                    # the real SDK invokes the callbacks as output arrives, then raises if the command is cut short
                    kw["on_stderr"]("WARDEN-START abc\n")
                    kw["on_stdout"]("partial ")
                    kw["on_stdout"]("out")
                    kw["on_stderr"]("é" * 40)
                    if "streamdie" in cmd:
                        raise _Exc("vm gone")
                    if "streamtimeout" in cmd:
                        raise _Timeout("deadline")
                    if "streamexit" in cmd:
                        raise _ExitExc("", "", 3)  # the exception's own copy is empty: callbacks are the truth
                    return types.SimpleNamespace(stdout="partial out", stderr="", exit_code=0)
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
        TimeoutException=_Timeout,
        InvalidArgumentException=_BadArg,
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


def test_e2b_template_granting_sudo_is_refused_for_verifier_phases(
        fake_e2b: list[_FakeSbx], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_FakeSbx, "grants_sudo", True)  # what E2B's base template does
    with pytest.raises(SandboxError, match="grants sudo"):
        e2b_mod.E2BProvider(api_key="k").create(Phase.ORACLE, IMG)
    assert fake_e2b[-1].killed  # the refused sandbox is torn down, never handed out
    e2b_mod.E2BProvider(api_key="k").create(Phase.PATCH, IMG)  # A needs no probe (it is untrusted anyway)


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


def test_e2b_creates_work_root_and_bad_argument_is_not_death(fake_e2b: list[_FakeSbx]) -> None:
    """Live finding (Dec 1): the base template has no /w, and a bad cwd raised InvalidArgumentException, which
    the adapter had reported as SandboxDead. A kernel-side argument error must never look like a VM death."""
    from kernel.sandboxes.base import ImageRef, Phase, SandboxError
    from kernel.sandboxes.e2b import E2BProvider

    box = E2BProvider(api_key="k").create(Phase.ORACLE, ImageRef("oracle", "t", "e2b:warden-oracle@unversioned"))
    sbx = fake_e2b[-1]
    assert any(c.startswith("mkdir -p /w") and kw.get("user") == "root" for c, kw in sbx.cmds)
    with pytest.raises(SandboxError) as ei:
        box.run(["badarg"])
    assert type(ei.value) is SandboxError and not sbx.killed


def _e2b_box(fake_e2b: list[_FakeSbx]) -> Any:
    from kernel.sandboxes.e2b import E2BProvider

    return E2BProvider(api_key="k").create(Phase.ORACLE, ImageRef("oracle", "t", "e2b:warden-oracle@unversioned"))


def test_e2b_streams_output_through_callbacks(fake_e2b: list[_FakeSbx]) -> None:
    box = _e2b_box(fake_e2b)
    r = box.run(["stream"])
    assert (r.exit_code, r.stdout, r.timed_out) == (0, b"partial out", False)
    assert r.stderr.startswith(b"WARDEN-START abc\n")
    assert callable(fake_e2b[-1].cmds[-1][1]["on_stdout"]) and callable(fake_e2b[-1].cmds[-1][1]["on_stderr"])


def test_e2b_death_and_timeout_keep_the_partial_output(fake_e2b: list[_FakeSbx]) -> None:
    from kernel.sandboxes.base import SandboxDead

    box = _e2b_box(fake_e2b)
    with pytest.raises(SandboxDead) as ei:
        box.run(["streamdie"])
    assert ei.value.stdout == b"partial out" and ei.value.stderr.startswith(b"WARDEN-START abc\n")
    assert fake_e2b[-1].killed

    box2 = _e2b_box(fake_e2b)
    r = box2.run(["streamtimeout"])
    assert r.timed_out and r.exit_code == -1
    assert r.stdout == b"partial out" and r.stderr.startswith(b"WARDEN-START abc\n")
    assert fake_e2b[-1].killed

    box3 = _e2b_box(fake_e2b)
    r3 = box3.run(["streamexit"])
    assert r3.exit_code == 3 and r3.stdout == b"partial out" and r3.stderr.startswith(b"WARDEN-START abc\n")
    assert not fake_e2b[-1].killed


def test_e2b_output_cap_keeps_the_head_and_flags_truncation(fake_e2b: list[_FakeSbx]) -> None:
    box = _e2b_box(fake_e2b)
    r = box.run(["stream"], max_output=20)
    assert r.stderr == b"WARDEN-START abc\n" + "é".encode()[:1] + b"" or len(r.stderr) == 20
    assert r.stderr[:17] == b"WARDEN-START abc\n" and r.truncated and r.stdout == b"partial out"


def test_e2b_exit_exception_without_callbacks_uses_its_own_output(fake_e2b: list[_FakeSbx]) -> None:
    box = _e2b_box(fake_e2b)
    r = box.run(["exit7"])
    assert (r.exit_code, r.stdout, r.stderr) == (7, b"o", b"e")


def test_sandbox_dead_defaults_carry_no_output() -> None:
    from kernel.sandboxes.base import SandboxDead

    exc = SandboxDead("gone")
    assert (exc.stdout, exc.stderr, str(exc)) == (b"", b"", "gone")
    assert isinstance(exc, SandboxError)


@pytest.mark.docker
@needs_docker
def test_docker_timeout_returns_the_partial_output(provider: Any, img: ImageRef) -> None:
    box = provider.create(Phase.SUT, img)
    try:
        r = box.run(["sh", "-c", "echo started >&2; echo out; sleep 30"], timeout_s=3)
        assert r.timed_out and r.stderr == b"started\n" and r.stdout == b"out\n"
    finally:
        box.kill()


@pytest.mark.docker
@needs_docker
def test_docker_dead_container_raises_with_the_partial_output(provider: Any, img: ImageRef) -> None:
    import threading
    import time

    from kernel.sandboxes.base import SandboxDead
    from kernel.sandboxes.docker_local import _docker

    box = provider.create(Phase.SUT, img)
    try:
        def remove() -> None:
            time.sleep(3)
            _docker("rm", "-f", box._cid, timeout=60)

        threading.Thread(target=remove, daemon=True).start()
        with pytest.raises(SandboxDead) as ei:
            box.run(["sh", "-c", "echo marker >&2; echo out; sleep 60"], timeout_s=50)
        assert ei.value.stderr == b"marker\n" and ei.value.stdout == b"out\n"
        with pytest.raises(SandboxDead):
            box.run(["true"])
    finally:
        box.kill()
