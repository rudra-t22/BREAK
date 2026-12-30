"""A killed scan leaves copies of the code in the temporary folder. A later start deletes them."""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from breaksec import semgrep_runner
from breaksec.semgrep_runner import MARKER, scan_folder

SRC = Path(semgrep_runner.__file__).parents[1]
TWO_DAYS = 2 * 24 * 60 * 60


@pytest.fixture
def temp(tmp_path, monkeypatch) -> Path:
    """An own temporary folder, so that the real one is never touched."""
    folder = tmp_path / "temp"
    folder.mkdir()
    # On Windows, leftovers are only deleted in the user's own folder.
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(semgrep_runner.tempfile, "tempdir", str(folder))
    return folder


def leftover(temp: Path, name="breaksec-scan-abcd1234", age=TWO_DAYS, sign=None) -> Path:
    folder = temp / name
    (folder / "tmp123" / "src").mkdir(parents=True)
    (folder / "tmp123" / "src" / "f000000.ts").write_text("const key = 'secret';\n")
    (folder / MARKER).write_bytes(semgrep_runner._SIGN if sign is None else sign)
    then = time.time() - age
    os.utime(folder / MARKER, (then, then))
    if sys.platform != "win32":
        folder.chmod(0o700)
    return folder


def a_scan() -> None:
    with scan_folder() as folder:
        assert (folder / MARKER).is_file()
    assert not folder.exists()


def link(target: Path, at: Path) -> None:
    """A junction on Windows, which needs no rights, and a link elsewhere."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(at))
    else:
        at.symlink_to(target, target_is_directory=True)


def test_an_old_folder_of_a_killed_scan_is_deleted(temp):
    old = leftover(temp)
    a_scan()
    assert not old.exists()
    assert list(temp.iterdir()) == []


def test_everything_else_stays(temp):
    stay = [
        leftover(temp, "breaksec-scan-new00000", age=60 * 60),  # not a day old
        leftover(temp, "breaksec-scan-nosign00", sign=b"something else\n"),
        leftover(temp, "breaksec-abcd1234"),  # not our pattern
        leftover(temp, "breaksec-scan-abcd1234-backup"),
        leftover(temp, "other"),
    ]
    unmarked = leftover(temp, "breaksec-scan-unmarked")
    (unmarked / MARKER).unlink()
    a_scan()
    for folder in [*stay, unmarked]:
        assert (folder / "tmp123" / "src" / "f000000.ts").exists(), folder.name


def test_links_are_never_followed(temp, tmp_path):
    elsewhere = leftover(tmp_path, "elsewhere")  # looks right, but is not in the temporary folder
    link(elsewhere, temp / "breaksec-scan-link0000")
    old = leftover(temp)
    link(elsewhere, old / "inside")
    link(elsewhere, old / "tmp123" / "deeper")
    a_scan()
    assert not old.exists()
    assert (elsewhere / "tmp123" / "src" / "f000000.ts").exists()
    assert (elsewhere / MARKER).exists()


# A scan that is still running, or was killed. It makes its folder look two days old.
SCAN = """
import os, sys, tempfile, time
from breaksec.semgrep_runner import MARKER, scan_folder
tempfile.tempdir = sys.argv[1]
with scan_folder() as folder:
    (folder / "f000000.ts").write_text("code")
    then = time.time() - 2 * 24 * 60 * 60
    os.utime(folder / MARKER, (then, then))
    print(folder, flush=True)
    time.sleep(30)
"""


def test_a_running_scan_is_never_touched_and_a_killed_one_is_cleaned_up(temp):
    env = os.environ | {"PYTHONPATH": str(SRC)}
    command = [sys.executable, "-c", SCAN, str(temp)]
    running = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, text=True)
    try:
        folder = Path(running.stdout.readline().strip())
        a_scan()
        assert (folder / "f000000.ts").exists()
    finally:
        running.kill()
        running.wait(30)
    # On Windows, the venv's python.exe starts the real one, which ends a moment later.
    deadline = time.monotonic() + 10
    while folder.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
        a_scan()
    assert not folder.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="elsewhere the owner of the folder is asked")
def test_on_windows_a_shared_temporary_folder_is_left_alone(temp, tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    old = leftover(temp)
    a_scan()
    assert old.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such file modes")
def test_a_folder_that_others_can_write_to_stays(temp):
    old = leftover(temp)
    old.chmod(0o777)
    a_scan()
    assert old.exists()


def test_only_a_few_at_each_start(temp, monkeypatch):
    monkeypatch.setattr(semgrep_runner, "MAX_LEFTOVERS", 2)
    for number in range(5):
        leftover(temp, f"breaksec-scan-{number:08}")
    a_scan()
    assert len(list(temp.iterdir())) == 3


def test_an_error_does_not_stop_the_scan(temp, monkeypatch):
    old = leftover(temp)

    def refuse(folder):
        raise PermissionError("in use")

    monkeypatch.setattr(semgrep_runner, "_delete", refuse)
    with scan_folder() as folder:
        assert folder.is_dir()
    assert old.exists()
