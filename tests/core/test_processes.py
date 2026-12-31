"""Programs that BREAK starts must end together with BREAK, also when it is killed."""

import ctypes
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from breaksec import check_runner, processes
from breaksec.models import Repo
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


def alive(pid: int) -> bool:
    if sys.platform != "win32":  # not on Windows, where os.kill ends the process
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.OpenProcess.restype = ctypes.c_void_p
    handle = kernel32.OpenProcess(0x00100000, False, pid)  # may only wait for it
    if not handle:
        return False
    running = kernel32.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102  # still waiting
    kernel32.CloseHandle(ctypes.c_void_p(handle))
    return running


# A check that is stuck in a slow pattern, which no thread of its process can interrupt. Left
# alone it takes minutes.
STUCK = r"""
import os, re
from pathlib import Path

def check(repo):
    Path("pid.part").write_text(str(os.getpid()))
    os.replace("pid.part", "pid")
    re.match(r"(a+)+$", "a" * 32 + "b")
    return []
"""
# Plays the part of BREAK. The folder has no Git, so nothing else is started before the check.
RUN_CHECKS = """
from pathlib import Path
from breaksec.check_runner import run_checks
from breaksec.models import Repo

if __name__ == "__main__":
    run_checks(Repo(Path.cwd(), {}), ["stuck_check"])
"""


@pytest.mark.parametrize(
    "how",
    ["kill"] if sys.platform == "win32" else ["kill", "terminate", "hangup"],
)
def test_check_processes_end_when_break_is_killed(tmp_path, how):
    (tmp_path / "stuck_check.py").write_text(STUCK)
    (tmp_path / "parent.py").write_text(RUN_CHECKS)
    env = os.environ | {"PYTHONPATH": os.pathsep.join([str(SRC), str(tmp_path)])}
    parent = subprocess.Popen(
        [sys.executable, "parent.py"], cwd=tmp_path, env=env, stderr=subprocess.PIPE
    )
    pid = 0
    try:
        assert wait_until((tmp_path / "pid").exists, 30)
        pid = int((tmp_path / "pid").read_text())
        time.sleep(0.5)  # now it is inside the slow pattern
        assert alive(pid)
        if how == "hangup":
            parent.send_signal(signal.SIGHUP)
        elif how == "terminate":
            parent.terminate()
        else:
            parent.kill()
        parent.wait(30)
        assert wait_until(lambda: not alive(pid), 10), "the check process is still running"
        assert b"Traceback" not in parent.communicate(timeout=30)[1]
    finally:
        parent.kill()
        if pid and alive(pid):
            os.kill(pid, signal.SIGTERM if sys.platform == "win32" else signal.SIGKILL)


# Plays the part of BREAK in a terminal of its own, and presses Ctrl+C while a check runs. BREAK
# itself only notes it here, so that we can see what the check process made of it.
PRESS = """
import ctypes, os, signal, sys, threading, time
from pathlib import Path
from breaksec.check_runner import run_checks
from breaksec.models import Repo

pressed = []

def press():
    while not Path("pid").exists():
        time.sleep(0.05)
    if sys.platform == "win32":
        ctypes.WinDLL("kernel32").GenerateConsoleCtrlEvent(0, 0)  # to all in this console
    else:
        os.killpg(0, signal.SIGINT)

if __name__ == "__main__":
    if sys.platform == "win32":  # a test run can have it switched off
        ctypes.WinDLL("kernel32").SetConsoleCtrlHandler(None, False)
    signal.signal(signal.SIGINT, lambda *args: pressed.append(1))
    threading.Thread(target=press, daemon=True).start()
    warnings = []  # the checks run in a thread of their own, as in a scan
    check = lambda: warnings.extend(run_checks(Repo(Path.cwd(), {}), ["wait_check"])[1])
    work = threading.Thread(target=check)
    work.start()
    while work.is_alive():
        work.join(0.2)
    print(warnings, len(pressed))
"""
WAIT = """
import os, time
from pathlib import Path

def check(repo):
    Path("pid").write_text(str(os.getpid()))
    time.sleep(2)
    return []

def not_checked(repo):
    return ["checked"]
"""


def test_check_processes_ignore_ctrl_c(tmp_path):
    (tmp_path / "wait_check.py").write_text(WAIT)
    (tmp_path / "parent.py").write_text(PRESS)
    env = os.environ | {"PYTHONPATH": os.pathsep.join([str(SRC), str(tmp_path)])}
    own = {"start_new_session": True}
    if sys.platform == "win32":
        hidden = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW)
        own = {"creationflags": subprocess.CREATE_NEW_CONSOLE, "startupinfo": hidden}
    done = subprocess.run(
        [sys.executable, "parent.py"], cwd=tmp_path, env=env, capture_output=True, timeout=60, **own
    )
    assert done.stdout.strip() == b"['checked'] 1", done.stderr
    assert b"Traceback" not in done.stderr


def test_a_check_process_whose_start_is_cut_off_ends_quietly(capfd):
    ours, theirs = check_runner._PROCESSES.Pipe()
    worker = check_runner._PROCESSES.Process(target=check_runner._work, args=(theirs, 10**9))
    worker.start()
    theirs.close()
    ours.close()  # BREAK is gone before it sent the repo
    worker.join(30)
    assert worker.exitcode == 0
    assert "Traceback" not in capfd.readouterr().err


def test_no_new_check_process_while_break_is_ending(tmp_path, monkeypatch):
    for name in ("end_first", "end_second"):
        (tmp_path / f"{name}.py").write_text("import os\ndef check(repo):\n    os._exit(0)\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    started = []
    give = check_runner._give
    monkeypatch.setattr(check_runner, "_give", lambda c, todo: started.append(1) or give(c, todo))
    ended = type("Ended", (), {"is_alive": lambda self: False})()
    monkeypatch.setattr(check_runner.threading, "main_thread", lambda: ended)
    _, warnings = check_runner.run_checks(Repo(Path(), {}), ["end_first", "end_second"])
    assert len(started) == 1
    assert len(warnings) == 2


def test_a_dead_check_process_is_no_longer_watched_when_the_next_one_starts(tmp_path, monkeypatch):
    # Starting a process frees the numbers of the dead ones, and another program may get them.
    (tmp_path / "end_at_once.py").write_text("import os\ndef check(repo):\n    os._exit(0)\n")
    (tmp_path / "quiet_check.py").write_text("def check(repo):\n    return []\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    seen = []

    def watch(pid):
        seen.append("watch")
        return lambda: seen.append("call off")

    monkeypatch.setattr(check_runner, "end_with_us", watch)
    check_runner.run_checks(Repo(Path(), {}), ["end_at_once", "quiet_check"])
    assert seen == ["watch", "call off", "watch", "call off"]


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
