"""Limits for processes: their memory, and that a program that BREAK runs never outlives it.

BREAK can be stopped in a way that no Python code can react to, such as a killed task or a
closed window. So the operating system has to notice it for us:

- Windows: BREAK puts itself in a "job", and everything it starts is in that job too.
  Windows ends the whole job when BREAK ends.
- macOS and Linux: BREAK holds one end of a pipe that closes by itself when BREAK ends.
  A tiny shell next to the program waits for that, and then ends the program's whole group.

The same holds for the processes that run the Python checks (see check_runner.py).
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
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

# For a process that is not ours to start with a shell. It waits until its input closes.
_WATCH_OTHER = 'read -r _; kill -s KILL "$1"'

_job_lock = threading.Lock()
_job_tried = False


def computer_memory() -> int:
    """This computer's memory in gigabytes. 8 if it doesn't say."""
    try:
        if sys.platform != "win32":
            return round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1e9)
        import ctypes

        kilobytes = ctypes.c_ulonglong()
        ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kilobytes))
        return round(kilobytes.value / 1e6) or 8
    except (OSError, ValueError, AttributeError):
        return 8


def limit_memory(limit: int) -> None:
    """For a process that reads hostile files: it can't use more memory than this.

    Windows and Linux: asking for more fails, which is a MemoryError in Python. Windows counts
    the memory that the process has asked for, Linux the addresses that it has taken.

    macOS accepts such limits but doesn't apply them. So a thread looks twenty times a second,
    and ends the whole process when it has grown too large. That protects less: the process can
    pass the limit between two looks, or during one long call that keeps the thread from running,
    and memory that macOS has compressed or swapped out may not count.

    If the system refuses, the scan goes on without a limit.
    """
    limit = min(limit, sys.maxsize)  # a 32-bit Python can't have more anyway
    with suppress(OSError, ValueError, AttributeError):  # AttributeError: no such function
        if sys.platform == "win32":
            _join_job(limit)
        elif sys.platform == "darwin":
            threading.Thread(target=_end_if_larger, args=(limit,), daemon=True).start()
        else:
            import resource

            soft, hard = resource.getrlimit(resource.RLIMIT_AS)
            lowest = min(x for x in (limit, soft, hard) if x != resource.RLIM_INFINITY)
            resource.setrlimit(resource.RLIMIT_AS, (lowest, hard))


def _end_if_larger(limit: int) -> None:
    import resource

    # The largest size so far: macOS counts it in bytes (Linux in kilobytes).
    while resource.getrusage(resource.RUSAGE_SELF).ru_maxrss <= limit:
        time.sleep(0.05)
    os._exit(1)


def end_with_us(pid: int) -> Callable[[], None]:
    """macOS and Linux: end the process `pid`, which BREAK started, when BREAK ends. A shell does
    it, because a process that is busy with a slow pattern can't watch for that itself.

    Returns what calls the watch off. Call it while the process has not been waited for, so that
    its number can't belong to another process by then. On Windows the job does all of this: see
    end_children_with_us, which must come before the process starts.
    """
    if sys.platform != "win32":
        with suppress(OSError):  # no shell: then the process is only ended while BREAK runs
            watcher = subprocess.Popen(
                [_SHELL, "-c", _WATCH_OTHER, "sh", str(pid)],
                stdin=subprocess.PIPE,  # only BREAK holds the other end
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,  # Ctrl+C must not end the watcher
            )

            def call_off() -> None:
                watcher.kill()  # before its input closes, or it would act
                watcher.communicate()

            return call_off
    return lambda: None


def run_program(
    cmd: Sequence[str], cwd: Path, timeout: float, env: Mapping[str, str] | None = None
) -> tuple[int, bytes, bytes]:
    """Run a trusted program. On timeout, stop it and everything it started.

    Several threads can call this at the same time.
    """
    if sys.platform == "win32":
        end_children_with_us()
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


def end_children_with_us() -> None:
    """Windows: join a job once, before the first process starts. Elsewhere, do nothing.

    If Windows refuses, the scan still works: then a program can outlive BREAK, as before.
    """
    global _job_tried
    if sys.platform != "win32":
        return
    with _job_lock:
        if not _job_tried:
            _job_tried = True
            with suppress(OSError, AttributeError):  # AttributeError: no such Windows function
                _join_job()


def _join_job(memory: int = 0) -> None:
    """Put this process in a new Windows job. Without `memory`, the job ends everything in it
    when this process ends. With it, no process in the job can have more memory than that."""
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
    process_memory = 0x100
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
    limits.BasicLimitInformation.LimitFlags = process_memory if memory else kill_on_job_close
    limits.ProcessMemoryLimit = memory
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
    # Never close the job from here on: that could end this process. Windows does it when we end.
