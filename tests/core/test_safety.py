"""Attack BREAK with hostile repos. Each test is one way a scanner can be abused."""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from breaksec import safety
from breaksec.models import Repo
from breaksec.safety import (
    UnsafePathError,
    find_program,
    load_repo,
    printable,
    printable_name,
    run_program,
    write_file,
)


def make_link(link: Path, target: Path) -> None:
    if sys.platform == "win32":  # junctions, unlike symlinks, need no admin rights
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.fixture
def repo_dir(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    return path


def test_links_are_not_followed_when_reading(tmp_path, repo_dir):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.ts").write_text("x")
    make_link(repo_dir / "link", outside)
    repo = load_repo(repo_dir)
    assert repo.files == {}
    assert "skipped link: link" in repo.warnings


def test_links_are_not_followed_when_writing(tmp_path, repo_dir):
    outside = tmp_path / "outside"
    outside.mkdir()
    make_link(repo_dir / "link", outside)
    with pytest.raises(UnsafePathError):
        write_file(Repo(repo_dir, {}), "link/new.ts", "x")
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("path", ["../evil.ts", "a/../../evil.ts", "/evil.ts", "C:/evil.ts"])
def test_cannot_write_outside_the_repo(repo_dir, path):
    if path == "C:/evil.ts" and sys.platform != "win32":
        pytest.skip("only absolute on Windows")
    with pytest.raises(UnsafePathError):
        write_file(Repo(repo_dir, {}), path, "x")


def test_refuses_to_overwrite_a_file_that_changed_after_the_scan(repo_dir):
    (repo_dir / "a.ts").write_text("old")
    repo = load_repo(repo_dir)
    (repo_dir / "a.ts").write_text("edited by someone")
    with pytest.raises(UnsafePathError, match="changed"):
        write_file(repo, "a.ts", "new")
    assert (repo_dir / "a.ts").read_text() == "edited by someone"


def test_write_keeps_line_endings(repo_dir):
    (repo_dir / "a.ts").write_bytes(b"one\r\ntwo\r\n")
    repo = load_repo(repo_dir)
    write_file(repo, "a.ts", repo.files["a.ts"].replace("two", "2"))
    assert (repo_dir / "a.ts").read_bytes() == b"one\r\n2\r\n"


def test_large_and_binary_files_are_skipped_with_a_warning(repo_dir, monkeypatch):
    monkeypatch.setattr(safety, "MAX_FILE_BYTES", 10)
    (repo_dir / "big.ts").write_text("x" * 11)
    (repo_dir / "binary.ts").write_bytes(b"\xff\xfe")
    (repo_dir / "ok.ts").write_text("ok")
    repo = load_repo(repo_dir)
    assert list(repo.files) == ["ok.ts"]
    assert any("big.ts" in w for w in repo.warnings)
    assert any("binary.ts" in w for w in repo.warnings)


def test_file_count_is_capped(repo_dir, monkeypatch):
    monkeypatch.setattr(safety, "MAX_FILES", 2)
    for i in range(4):
        (repo_dir / f"{i}.ts").touch()
    repo = load_repo(repo_dir)
    assert len(repo.files) == 2
    assert any("too large" in w for w in repo.warnings)


def test_terminal_escapes_are_made_visible():
    assert printable("\x1b[2Jhi\u202e") == "\\x1b[2Jhi\\x202e"
    assert printable_name("a\n0 findings.ts") == "a\\n0 findings.ts"


def test_a_planted_program_is_not_used(repo_dir, monkeypatch):
    name = "git.exe" if sys.platform == "win32" else "git"
    planted = repo_dir / name
    shutil.copy(sys.executable, planted)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", str(repo_dir)]))
    monkeypatch.chdir(repo_dir)
    assert find_program("git", repo_dir) is None


def git(folder, *args):
    subprocess.run([shutil.which("git"), "-C", str(folder), *args], check=True, capture_output=True)


def test_tracked_files_are_listed(repo_dir):
    git(repo_dir, "init")
    (repo_dir / ".env").write_text("A=1")
    (repo_dir / "untracked.ts").touch()
    git(repo_dir, "add", ".env")
    assert load_repo(repo_dir).tracked == {".env"}


def test_git_config_in_the_repo_cannot_run_a_command(tmp_path, repo_dir):
    marker = tmp_path / "attacked"
    git(repo_dir, "init")
    (repo_dir / "a.ts").touch()
    git(repo_dir, "add", "a.ts")
    git(repo_dir, "config", "core.fsmonitor", f"touch '{marker.as_posix()}' #")
    # Prove the attack is real first: plain Git runs the command.
    git(repo_dir, "ls-files")
    git(repo_dir, "status")
    assert marker.exists()
    marker.unlink()
    assert load_repo(repo_dir).tracked == {"a.ts"}
    assert not marker.exists()


def test_a_timeout_also_stops_child_processes(tmp_path):
    marker = tmp_path / "still-running"
    child = f"import time; time.sleep(3); open({str(marker)!r}, 'w')"
    parent = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {child!r}])"
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_program([sys.executable, "-c", parent], tmp_path, timeout=1)
    assert time.monotonic() - start < 3
    time.sleep(3)
    assert not marker.exists()
