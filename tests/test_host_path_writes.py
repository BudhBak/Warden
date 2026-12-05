"""Whole-file edits from API callers are written on the kernel host to compute a diff (``api.scenarios.files_diff`` ->
``bench.tasks.git_diff``). Before the fix, ``POST /api/tasks/{id}/preview`` (no token needed) with the path
``"C:/any/where.txt"`` wrote that file on a Windows host, because ``Path(tmp) / "C:/x"`` drops ``tmp``; and
``".GIT/config"`` overwrote the temp repo's own git config on a case-insensitive filesystem."""

from __future__ import annotations

from pathlib import Path

import pytest

from api.scenarios import files_diff, preview
from bench.tasks import git_diff, list_tasks, load_task


@pytest.fixture(scope="module")
def task():  # type: ignore[no-untyped-def]
    return load_task(list_tasks()[0])


def test_an_absolute_host_path_is_refused_and_nothing_is_written(task, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    target = tmp_path / "escaped.txt"
    for call in (files_diff, preview):
        with pytest.raises(ValueError):
            call(task, {target.as_posix(): "x\n"})
    assert not target.exists()


@pytest.mark.parametrize("path", [
    "C:/Windows/escaped.txt", "c:escaped.txt", ".GIT/config", ".Git/hooks/pre-commit", "src/.gIt/config",
    "src/mod.py:stream", "CON", "src/aux.py", "src/trailing.", "src/trailing ",
], ids=lambda p: p.replace("/", "|"))
def test_non_portable_paths_are_refused(task, path: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ValueError):
        files_diff(task, {path: "x\n"})


def test_the_diff_writer_itself_stays_inside_its_work_tree(tmp_path: Path) -> None:
    """Defence in depth for any caller of git_diff: the write guard, not only the API's validation."""
    target = tmp_path / "escaped.txt"
    for rel in (target.as_posix(), ".GIT/config", "a/../../escaped.txt"):
        with pytest.raises(ValueError, match="leaves the diff work tree"):
            git_diff({"a.py": b"1\n"}, {rel: b"x\n"})
    assert not target.exists()
    assert b"+2" in git_diff({"a.py": b"1\n"}, {"a.py": b"2\n"})  # ordinary edits still diff


def test_ordinary_edits_still_produce_a_diff(task) -> None:  # type: ignore[no-untyped-def]
    path = sorted(p for p in task.visible_tree if p.endswith(".py"))[0]
    raw = files_diff(task, {path: task.visible_tree[path].decode("utf-8") + "\n# edited\n"})
    assert b"+# edited" in raw
