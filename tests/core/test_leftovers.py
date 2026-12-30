"""Where the temporary copies of the code are, and that those of a killed scan are deleted."""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from breaksec import safety, semgrep_runner, temp_copies
from breaksec.temp_copies import MARKER, scan_folder

SRC = Path(temp_copies.__file__).parents[1]
TWO_DAYS = 2 * 24 * 60 * 60


@pytest.fixture
def temp(tmp_path, monkeypatch) -> Path:
    """The folder in which the copies are made: one of this test's own."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    folder = tmp_path / ("local/breaksec-temp" if sys.platform == "win32" else "temp")
    folder.mkdir(parents=True)
    monkeypatch.setattr(temp_copies.tempfile, "tempdir", str(folder))
    return folder


def leftover(temp: Path, name="breaksec-scan-abcd1234", age=TWO_DAYS, sign=None) -> Path:
    folder = temp / name
    (folder / "tmp123" / "src").mkdir(parents=True)
    (folder / "tmp123" / "src" / "f000000.ts").write_text("const key = 'secret';\n")
    (folder / MARKER).write_bytes(temp_copies._SIGN if sign is None else sign)
    then = time.time() - age
    os.utime(folder / MARKER, (then, then))
    if sys.platform != "win32":
        folder.chmod(0o700)
    return folder


# A project that does not hold the temporary folder, whatever a test run uses for it.
PROJECT = Path(__file__).parent


def a_scan() -> None:
    with scan_folder(PROJECT) as folder:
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
from pathlib import Path
from breaksec.temp_copies import MARKER, scan_folder
tempfile.tempdir = sys.argv[1]
with scan_folder(Path(sys.argv[2])) as folder:
    (folder / "f000000.ts").write_text("code")
    then = time.time() - 2 * 24 * 60 * 60
    os.utime(folder / MARKER, (then, then))
    print(folder, flush=True)
    time.sleep(30)
"""


def test_a_running_scan_is_never_touched_and_a_killed_one_is_cleaned_up(temp):
    env = os.environ | {"PYTHONPATH": str(SRC)}
    command = [sys.executable, "-c", SCAN, str(temp), str(PROJECT)]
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


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such file modes")
def test_a_folder_that_others_can_write_to_stays(temp):
    old = leftover(temp)
    old.chmod(0o777)
    a_scan()
    assert old.exists()


def test_only_a_few_at_each_start(temp, monkeypatch):
    monkeypatch.setattr(temp_copies, "MAX_LEFTOVERS", 2)
    for number in range(5):
        leftover(temp, f"breaksec-scan-{number:08}")
    a_scan()
    assert len(list(temp.iterdir())) == 3


def test_an_error_does_not_stop_the_scan(temp, monkeypatch):
    old = leftover(temp)

    def refuse(folder):
        raise PermissionError("in use")

    monkeypatch.setattr(temp_copies, "_delete", refuse)
    with scan_folder(PROJECT) as folder:
        assert folder.is_dir()
    assert old.exists()


only_windows = pytest.mark.skipif(sys.platform != "win32", reason="only about Windows")


@pytest.fixture
def shared(temp, tmp_path, monkeypatch) -> Path:
    """A folder that everyone can change, named by every variable for temporary files."""
    folder = tmp_path / "shared"
    folder.mkdir()
    for name in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(name, str(folder))
    monkeypatch.setattr(temp_copies.tempfile, "tempdir", None)  # read the variables again
    return folder


def project_with_git(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    git = shutil.which("git")
    subprocess.run([git, "init", "-q", str(project)], check=True)
    (project / "a.js").write_text("const a = 1;\n")
    subprocess.run([git, "-C", str(project), "add", "a.js"], check=True)
    return project


@only_windows
def test_copies_never_go_where_the_temp_variables_say(temp, shared, tmp_path, monkeypatch):
    used = []
    run_program = safety.run_program

    def record(cmd, cwd, *rest):
        used.append(cwd)
        return run_program(cmd, cwd, *rest)

    monkeypatch.setattr(safety, "run_program", record)
    assert safety.git_tracked_files(project_with_git(tmp_path)) == {"a.js"}
    with scan_folder(PROJECT) as folder:
        used.append(folder)
        env = semgrep_runner._environment(sys.executable, folder / "part")
        assert {env[name] for name in ("TEMP", "TMP", "TMPDIR")} == {str(temp)}
    assert [path.parent for path in used] == [temp, temp]
    assert list(shared.iterdir()) == []
    assert list(temp.iterdir()) == []  # also the folder for Git is gone


@only_windows
@pytest.mark.parametrize("value", [None, "", "relative"])
def test_without_a_full_localappdata_nothing_is_copied(shared, monkeypatch, value):
    if value is None:
        monkeypatch.delenv("LOCALAPPDATA")
    else:
        monkeypatch.setenv("LOCALAPPDATA", value)
    with pytest.raises(OSError, match="LOCALAPPDATA"), scan_folder(PROJECT):
        pass
    assert list(shared.iterdir()) == []


@only_windows
@pytest.mark.parametrize("which", ["local", "local/breaksec-temp"])
def test_no_copies_through_a_link(temp, tmp_path, which):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    temp.rmdir()
    if which == "local":
        temp.parent.rmdir()
    link(elsewhere, tmp_path / which)
    with pytest.raises(OSError, match="is a link"), scan_folder(PROJECT):
        pass
    assert list(elsewhere.iterdir()) == []


@only_windows
@pytest.mark.parametrize("scanned", [".", "local", "local/breaksec-temp"])
def test_no_copies_inside_the_scanned_folder(temp, tmp_path, scanned):
    """Somebody can scan their whole profile, or LOCALAPPDATA itself."""
    with pytest.raises(OSError, match="inside the folder that you want to scan"):
        with scan_folder(tmp_path / scanned):
            pass
    assert list(temp.iterdir()) == []


@only_windows
def test_a_too_long_path_for_semgrep_is_said_clearly(temp, monkeypatch):
    error = b"[00.16][ERROR]: Error: exception Unix_error: too small\n socketpair \n"
    monkeypatch.setattr(semgrep_runner, "run_program", lambda *args: (2, b"", error))
    with scan_folder(PROJECT) as folder:
        work = folder / "part"
        work.mkdir()
        with pytest.raises(semgrep_runner.SemgrepUnusable, match="set LOCALAPPDATA to a shorter"):
            semgrep_runner._run(work, semgrep_runner.Part([], []), time.monotonic() + 60)
