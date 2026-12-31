"""Block network use, and writing outside the fuzz folder. Installed in every child.

This works with Python's audit events, so it covers Python code only. Semgrep and Git are
separate programs and are not covered.
"""

from __future__ import annotations

import os
import sys

SANDBOX = os.path.normcase(os.path.realpath(os.environ["FZ_SANDBOX"]))
VIOLATIONS: list[str] = []
_WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND
_CHANGES = {"os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod", "os.link", "os.symlink"}


def _outside(path: object) -> bool:
    if not isinstance(path, (str, bytes, os.PathLike)):
        return False
    name = os.fsdecode(path)
    if name.lower() in {"nul", os.devnull} or name.startswith("\\\\.\\pipe\\"):
        return False
    real = os.path.normcase(os.path.realpath(name))
    return not (real == SANDBOX or real.startswith(SANDBOX + os.sep))


def _audit(event: str, args: tuple) -> None:
    bad = None
    if event in {"socket.connect", "socket.getaddrinfo", "socket.bind", "socket.sendto"}:
        bad = f"network: {event}"
    elif event == "open":
        path, mode, flags = args
        writes = (mode and set(mode) & set("wax+")) or (isinstance(flags, int) and flags & _WRITES)
        if writes and _outside(path):
            bad = f"write outside the fuzz folder: {path}"
    elif event in _CHANGES and _outside(args[0]):
        bad = f"change outside the fuzz folder: {event} {args[0]}"
    if bad:
        VIOLATIONS.append(bad)
        raise PermissionError(bad)


sys.addaudithook(_audit)
