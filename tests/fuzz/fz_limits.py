"""Run the code under test in a child process with a time limit and a memory limit.

The child stays alive and gets one job after another, as one line of JSON each. On Windows it
sits in a "job object": Windows' own box for a process and everything that it starts. The box
limits the memory of each process, and ending the box ends the whole tree.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

MEMORY_LIMIT = 1_000_000_000  # bytes, for each process
CHILD = Path(__file__).parent / "fz_child.py"


def _box(process: subprocess.Popen):
    """Put the process into a job object. Gives its handle (Windows only)."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class Extended(ctypes.Structure):
        _fields_ = [
            ("Basic", Basic),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    job = kernel.CreateJobObjectW(None, None)
    limits = Extended()
    # 0x100: memory limit per process. 0x2000: closing the box ends all processes in it.
    limits.Basic.LimitFlags = 0x100 | 0x2000
    limits.ProcessMemoryLimit = MEMORY_LIMIT
    ok = kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
    if not ok or not kernel.AssignProcessToJobObject(job, int(process._handle)):
        process.kill()
        raise OSError(f"could not limit the child process: {ctypes.get_last_error()}")
    return kernel, job


# Read here, once: tests/conftest.py points the variable at a folder with a longer path later.
_BASE = os.environ["LOCALAPPDATA"] if sys.platform == "win32" else None


def make_folder() -> Path:
    """The fuzz folder: below the user's own LOCALAPPDATA on Windows, never in TMPDIR, which some
    programs set to a folder that everyone can change. Short, as Semgrep fails with long paths."""
    return Path(tempfile.mkdtemp(prefix="bf-", dir=_BASE)).resolve()


def delete_folder(folder: Path) -> None:
    """Delete a folder that make_folder made in this run, also its read-only files."""

    def writable(function, path, error) -> None:
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)
            function(path)

    for _ in range(5):
        shutil.rmtree(folder, onexc=writable)
        if not folder.exists():
            return
        time.sleep(1)  # an ended process can hold a file for a moment
    print(f"could not delete the fuzz folder, please look at it: {folder}", file=sys.stderr)


class Worker:
    def __init__(self, src: Path, sandbox: Path, hash_seed: int = 0) -> None:
        self.src, self.sandbox, self.hash_seed = src, sandbox, hash_seed
        self.process: subprocess.Popen | None = None
        self.jobs = 0

    def _start(self) -> None:
        # Short names: Semgrep makes a socket file below TEMP, and its path may only be short.
        temp = Path(tempfile.mkdtemp(prefix="", dir=self.sandbox))
        hook = self.sandbox / "hook"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "SEMGREP"))}
        env |= {
            "TEMP": str(temp / "t"),
            "TMP": str(temp / "t"),
            "TMPDIR": str(temp / "t"),
            "LOCALAPPDATA": str(temp / "l"),
            "HOME": str(temp / "h"),
            "USERPROFILE": str(temp / "h"),
            "PYTHONHASHSEED": str(self.hash_seed),
            "PYTHONPATH": os.pathsep.join([str(hook), str(self.src)]),
            "FZ_SANDBOX": str(self.sandbox),
            "PYTHONDONTWRITEBYTECODE": "1",  # no .pyc files in the source folder
        }
        # Three folders side by side: a scanned repo (below "t") must never contain LOCALAPPDATA,
        # where newer versions put their copies of the code and refuse to scan it.
        for name in ("t", "l", "h"):
            (temp / name).mkdir()
        self.errors = temp / "stderr.txt"
        with self.errors.open("wb") as errors:
            self.process = subprocess.Popen(
                [sys.executable, "-P", "-X", "utf8", str(CHILD)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=errors,
                cwd=temp / "t",
                env=env,
                start_new_session=sys.platform != "win32",
            )
        self.box = _box(self.process)
        self.answers: queue.Queue[bytes] = queue.Queue()
        threading.Thread(target=self._read, args=(self.process, self.answers), daemon=True).start()
        self.jobs = 0

    @staticmethod
    def _read(process: subprocess.Popen, answers: queue.Queue) -> None:
        for line in process.stdout:
            answers.put(line)
        answers.put(b"")

    def stop(self) -> None:
        if self.process is None:
            return
        if self.box:
            kernel, job = self.box
            kernel.TerminateJobObject(job, 1)
            kernel.CloseHandle(job)
        else:
            os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait()
        self.process = None

    def ask(self, job: dict, seconds: float) -> dict:
        """The child's answer, or {"status": "hang" or "died"}."""
        if self.process is None or self.jobs >= 150:  # a fresh one now and then
            self.stop()
            self._start()
        self.jobs += 1
        stacks = self.errors.with_name("stacks.txt")
        job = {**job, "stacks": str(stacks), "seconds": seconds}
        try:
            self.process.stdin.write(json.dumps(job).encode() + b"\n")
            self.process.stdin.flush()
            line = self.answers.get(timeout=seconds)
        except queue.Empty:
            self.stop()
            stack = stacks.read_text("utf-8", "replace") if stacks.exists() else ""
            return {"status": "hang", "stack": stack}
        except OSError:
            line = b""
        if not line:
            process = self.process
            self.stop()
            tail = self.errors.read_text("utf-8", "replace")[-1500:]
            return {"status": "died", "code": process.returncode, "stderr": tail}
        return json.loads(line)
