"""Runs a trusted program (Semgrep, Git) so that it never outlives BREAK.

BREAK can be stopped in a way that no Python code can react to, such as a killed task or a
closed window. So the operating system has to notice it for us:

- Windows: BREAK puts itself in a "job", and everything it starts is in that job too.
  Windows ends the whole job when BREAK ends.
- macOS and Linux: BREAK holds one end of a pipe that closes by itself when BREAK ends.
  A tiny shell next to the program waits for that, and then ends the program's whole group.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
from collections.abc import Mapping, Sequence
from contextlib import suppress
from pathlib import Path

_SHELL = "/bin/sh"
# Runs in the program's own session, before the program itself, so there is no moment without
# a watcher. Line by line:
# 1. The pipe arrives as input. Keep it as number 3, and give the program an empty input.
# 2. In the background: wait until the pipe closes, then end every process in this group ("0").
#    That includes the watcher itself. It must not hold the program's output open.
# 3. Become the program (same process id), without the pipe.
# The command is passed as separate arguments ("$@"), so the shell never interprets it.
_WATCHED = """\
exec 3<&0 </dev/null
(read -r _ <&3; kill -s KILL 0) >/dev/null 2>&1 &
exec "$@" 3<&-
"""

_job_lock = threading.Lock()
_job_tried = False


def run_program(
    cmd: Sequence[str], cwd: Path, timeout: float, env: Mapping[str, str] | None = None
) -> tuple[int, bytes, bytes]:
    """Run a trusted program. On timeout, stop it and everything it started.

    Several threads can call this at the same time.
    """
    if sys.platform == "win32":
        _end_children_with_us()
        return _run(cmd, cwd, timeout, env, subprocess.DEVNULL)
    # If one of them is missing, start the command directly: it gives the usual error.
    if not all(os.access(program, os.X_OK) for program in (_SHELL, cmd[0])):
        return _run(cmd, cwd, timeout, env, subprocess.DEVNULL)
    # Python doesn't pass our end on to any program, so only BREAK holds it.
    read_end, our_end = os.pipe()
    try:
        return _run([_SHELL, "-c", _WATCHED, "sh", *cmd], cwd, timeout, env, read_end)
    finally:
        os.close(read_end)
        os.close(our_end)  # the watcher ends now, with anything the program left running


def _run(
    cmd: Sequence[str], cwd: Path, timeout: float, env: Mapping[str, str] | None, stdin: int
) -> tuple[int, bytes, bytes]:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=sys.platform != "win32",
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except BaseException:  # a timeout, or the user pressing Ctrl+C
        _kill_tree(proc)
        proc.communicate()
        raise
    return proc.returncode, out, err


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    # Semgrep starts a second program, so stopping only the first is not enough.
    if sys.platform == "win32":
        taskkill = Path(os.environ["SYSTEMROOT"]) / "System32" / "taskkill.exe"
        subprocess.run([str(taskkill), "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        proc.kill()
    else:
        with suppress(ProcessLookupError):  # it can end by itself at this very moment
            os.killpg(proc.pid, signal.SIGKILL)


def _end_children_with_us() -> None:
    """Windows: join a job once, before the first program starts.

    If Windows refuses, the scan still works: then a program can outlive BREAK, as before.
    """
    global _job_tried
    with _job_lock:
        if not _job_tried:
            _job_tried = True
            with suppress(OSError, AttributeError):  # AttributeError: no such Windows function
                _join_job()


def _join_job() -> None:
    import ctypes
    from ctypes import wintypes

    # These two structures and numbers are in Windows' winnt.h.
    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", ctypes.c_ulonglong * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kill_on_job_close = 0x2000
    extended_limit_information = 9

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    # No name, and not passed on to the programs that we start: only BREAK holds this job.
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = kill_on_job_close
    # If BREAK already runs in a job (a terminal, VS Code, CI), Windows puts ours inside it.
    if not (
        kernel32.SetInformationJobObject(
            job, extended_limit_information, ctypes.byref(limits), ctypes.sizeof(limits)
        )
        and kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess())
    ):
        error = ctypes.WinError(ctypes.get_last_error())
        kernel32.CloseHandle(job)
        raise error
    # Never close the job from here on: that would end BREAK itself. Windows does it when we end.
