"""What every job needs inside the child: writing the input, noting failures, checking output."""

from __future__ import annotations

import ast
import os
import shutil
import sys
import tempfile
import traceback
import unicodedata
from pathlib import Path

# Only a placeholder is saved in input files. So no key-shaped text lands in Git.
PLACEHOLDER = b"FZSECRET"
SECRET = "sk_" + "live_" + "FuZz0Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8"


# What BREAK's warnings say when a part of it did not run. Other "NOT CHECKED" warnings, such
# as "there is no code here", are its honest answer about an input that it did judge.
NOT_RUN = ("did not finish", "crashed (", "stopped after", "ended too early")


def not_run(text: str) -> bool:
    return any(sign in text for sign in NOT_RUN)


class Job:
    def __init__(self, data: dict) -> None:
        self.data = data
        self.failures: list[dict] = []
        self.folders: list[Path] = []

    def fail(self, oracle: str, cause: str, detail: str = "") -> None:
        self.failures.append({"oracle": oracle, "cause": cause, "detail": detail[:600]})

    def crashed(self, where: str, error: BaseException) -> None:
        if isinstance(error, MemoryError):
            self.fail("memory", f"MemoryError in {where}", place(error))
        else:
            self.fail("crash", f"{type(error).__name__} at {place(error)}", f"{where}: {error!r}")

    def folder(self, files: dict[str, str]) -> Path:
        """A new folder with these files. The text in a job stands for bytes (latin-1)."""
        root = Path(tempfile.mkdtemp(prefix="r"))
        self.folders.append(root)
        for path, text in files.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("latin-1").replace(PLACEHOLDER, SECRET.encode()))
        return root

    def clean(self) -> None:
        os.chdir(tempfile.gettempdir())
        for folder in self.folders:
            shutil.rmtree(folder, ignore_errors=True)

    def output(self, channel: str, text: str) -> None:
        """No raw control or invisible characters, and never the secret from the input."""
        for c in set(text):
            category = unicodedata.category(c)
            if c not in "\n\t\r" and category in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
                self.fail("output", f"raw {category} character in {channel}", f"U+{ord(c):04X}")
        if "\r" in text.replace("\r\n", "\n"):
            self.fail("output", f"raw carriage return in {channel}")
        if SECRET in text:
            self.fail("output", f"the secret is printed in {channel}")


def place(error: BaseException) -> str:
    """The deepest line of BREAK's own code in the traceback, as file:function."""
    frames = traceback.extract_tb(error.__traceback__)
    ours = [f for f in frames if "breaksec" in f.filename] or frames
    if not ours:
        return "?"
    name = ours[-1].filename.replace("\\", "/").split("breaksec/")[-1]
    return f"{name}:{ours[-1].name}"


def peak_memory() -> int:
    """The most memory that this process has used so far, in bytes."""
    if sys.platform != "win32":
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in (
                "PeakWorkingSetSize",
                "WorkingSetSize",
                "QuotaPeakPagedPoolUsage",
                "QuotaPagedPoolUsage",
                "QuotaPeakNonPagedPoolUsage",
                "QuotaNonPagedPoolUsage",
                "PagefileUsage",
                "PeakPagefileUsage",
            )
        ]

    counters = Counters(cb=ctypes.sizeof(Counters))
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
    return counters.PeakPagefileUsage


def python_cannot_read(data: bytes) -> bool:
    """The reference for Python files: Python's own parser."""
    try:
        ast.parse(data)
    except (SyntaxError, ValueError):
        return True
    except (RecursionError, MemoryError):
        return False  # too deep for Python itself: we can't tell
    return False
