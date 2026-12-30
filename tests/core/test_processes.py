"""Programs that BREAK starts must end together with BREAK, also when it is killed."""

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from breaksec import processes
from breaksec.processes import run_program

SRC = Path(processes.__file__).parents[1]
# A program that starts a second one, as Semgrep does. Each writes "beat" lines to its own file
# while it runs, for at most 30 seconds, so a failed test leaves nothing behind for long.
BEAT = """
import sys, time
for _ in range(300):
    with open(sys.argv[1], "a") as file:
        file.write("beat ")
    time.sleep(0.1)
"""
CHILD = f"""
import subprocess, sys
subprocess.Popen([sys.executable, "-c", {BEAT!r}, sys.argv[2]])
exec({BEAT!r})
"""
# Plays the part of BREAK: runs that program from two threads at once.
PARENT = f"""
import sys, threading
from pathlib import Path
from breaksec.processes import run_program

def run(name):
    files = [f"{{name}}-child", f"{{name}}-grandchild"]
    run_program([sys.executable, "-c", {CHILD!r}, *files], Path.cwd(), 60)

threads = [threading.Thread(target=run, args=(name,)) for name in ("one", "two")]
for thread in threads:
    thread.start()
for thread in threads:  # as BREAK does: some Pythons start no threads after the main one ends
    thread.join()
"""


def sizes(folder: Path) -> list[int]:
    return [file.stat().st_size for file in sorted(folder.iterdir())]


def wait_until(condition, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.1)
    return condition()


def all_stopped(folder: Path) -> bool:
    before = sizes(folder)
    time.sleep(1)
    return sizes(folder) == before


@pytest.mark.parametrize(
    "how",
    ["kill"]
    if sys.platform == "win32"
    else ["kill", "terminate", "hangup"],  # hangup: the terminal window is closed
)
def test_programs_end_when_break_is_killed(tmp_path, how):
    beats = tmp_path / "beats"
    beats.mkdir()
    parent = subprocess.Popen(
        [sys.executable, "-c", PARENT], cwd=beats, env=os.environ | {"PYTHONPATH": str(SRC)}
    )
    try:
        assert wait_until(lambda: len(sizes(beats)) == 4 and all(sizes(beats)), 20)
        assert not all_stopped(beats)  # the test can tell that they run
    finally:
        if how == "hangup":
            parent.send_signal(signal.SIGHUP)
        elif how == "terminate":
            parent.terminate()
        else:
            parent.kill()
        parent.wait(10)
    assert wait_until(lambda: all_stopped(beats), 5)


def test_a_normal_run_returns_status_and_output(tmp_path):
    code = (
        "import sys; print(sys.argv[1:], repr(sys.stdin.read()));sys.stderr.write('e'); sys.exit(3)"
    )
    odd = ["a b", "$HOME; echo x", "'\"*"]  # nothing may interpret these
    start = time.monotonic()
    status, out, err = run_program([sys.executable, "-c", code, *odd], tmp_path, 30)
    assert (status, out.decode().strip(), err) == (3, f"{odd} ''", b"e")
    assert time.monotonic() - start < 15  # nothing keeps the output open


def test_break_keeps_its_own_exit_status(tmp_path):
    """On Windows, BREAK is in the job that ends with it."""
    code = (
        "import sys; from pathlib import Path; from breaksec.processes import run_program;"
        "run_program([sys.executable, '-c', ''], Path.cwd(), 30); print('done'); sys.exit(7)"
    )
    env = os.environ | {"PYTHONPATH": str(SRC)}
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True)
    assert (done.returncode, done.stdout.strip(), done.stderr) == (7, b"done", b"")


def test_a_missing_program_is_an_error(tmp_path):
    with pytest.raises(OSError):
        run_program([str(tmp_path / "missing")], tmp_path, 10)


def test_a_timeout_stops_only_its_own_program(tmp_path):
    results = []
    slow = [sys.executable, "-c", "import time; time.sleep(4); print('finished')"]
    other = threading.Thread(target=lambda: results.append(run_program(slow, tmp_path, 30)))
    other.start()
    beats = tmp_path / "beats"
    beats.mkdir()
    files = [str(beats / "child"), str(beats / "grandchild")]
    with pytest.raises(subprocess.TimeoutExpired):
        run_program([sys.executable, "-c", CHILD, *files], tmp_path, 2)
    assert all_stopped(beats)
    other.join(30)
    assert [(status, out.strip()) for status, out, _ in results] == [(0, b"finished")]


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has jobs")
def test_a_scan_still_works_without_a_job(tmp_path, monkeypatch):
    def refuse():
        raise OSError("refused")

    monkeypatch.setattr(processes, "_job_tried", False)
    monkeypatch.setattr(processes, "_join_job", refuse)
    assert run_program([sys.executable, "-c", ""], tmp_path, 30)[0] == 0
