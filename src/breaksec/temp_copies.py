"""The temporary folders for copies of the scanned code, and of Git's list of its files.

On Windows they are all below LOCALAPPDATA, where only this user can get in. The variables
TEMP, TMP and TMPDIR are not used there: some programs set them to a folder that everyone on the
computer can change. On macOS and Linux the folders are made so that only this user can open
them, wherever they are.

A folder that a killed scan left behind is deleted at a later start: see scan_folder.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

# The folders for the copies of the code. Only what has this name and this file in it is ever
# deleted.
FOLDER_PREFIX = "breaksec-scan-"
_FOLDER_NAME = re.compile(FOLDER_PREFIX + r"[a-z0-9_]{8}")  # as tempfile makes them
MARKER = "made-by-breaksec"
_SIGN = b"BREAK made this folder for copies of scanned code. It is safe to delete.\n"
LEFTOVER_SECONDS = 24 * 60 * 60  # much longer than any scan
MAX_LEFTOVERS = 20  # for one start, so that a start never takes long


def _parent(project: Path) -> Path:
    """Where the folders are made, for a scan of `project`."""
    if sys.platform != "win32":
        return Path(tempfile.gettempdir())
    local = Path(os.environ.get("LOCALAPPDATA", ""))
    if not local.is_absolute():
        raise OSError(
            "LOCALAPPDATA does not name a folder, so there is no private place for copies "
            "of the code"
        )
    parent = local / "breaksec-temp"
    for folder in (local, parent):
        if folder.is_symlink() or folder.is_junction():
            raise OSError(f"{folder} is a link, so BREAK puts no copies of code there")
    # Never inside the scanned project, also when somebody scans a folder above it.
    if parent.resolve().is_relative_to(project.resolve()):
        raise OSError(
            f"BREAK puts temporary copies of the code in {parent}, which is inside the folder "
            "that you want to scan. Scan the folder of your project instead."
        )
    parent.mkdir(parents=True, exist_ok=True)
    return parent


@contextmanager
def scan_folder(project: Path) -> Iterator[Path]:
    """A new temporary folder for copies from `project`. First deletes what killed scans left."""
    temp = _parent(project)
    with suppress(Exception):  # tidying up must never stop a scan
        _delete_leftovers(temp)
    folder = Path(tempfile.mkdtemp(prefix=FOLDER_PREFIX, dir=temp))  # only for this user
    try:
        with open(folder / MARKER, "wb") as marker:
            marker.write(_SIGN)
            marker.flush()
            # Held until this file is closed, also by the system if BREAK is killed.
            with suppress(OSError):
                _lock(marker.fileno())
            yield folder
    finally:
        with suppress(OSError):  # if something stays, it goes at a later start
            _delete(folder)


def _lock(file: int) -> None:
    """Lock an open file, without waiting. OSError if somebody else has locked it."""
    os.lseek(file, 0, os.SEEK_SET)
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(file, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _delete_leftovers(temp: Path) -> None:
    """Delete the folders of scans that were killed. On macOS and Linux other users can also write
    to the temporary folder, so everything is checked, and whatever is unexpected stays."""
    deleted = 0
    with os.scandir(temp) as entries:
        for entry in entries:
            if deleted >= MAX_LEFTOVERS:
                return
            if _FOLDER_NAME.fullmatch(entry.name):
                with suppress(Exception):  # then on to the next folder
                    if _is_leftover(Path(entry.path)):
                        _delete(Path(entry.path))
                        deleted += 1


def _is_leftover(folder: Path) -> bool:
    """Is it a folder that BREAK made more than a day ago, and that no running scan holds?"""
    top, marker = os.lstat(folder), os.lstat(folder / MARKER)
    # lstat looks at a link itself. On Windows a junction looks like a folder, so ask for that.
    if not stat.S_ISDIR(top.st_mode) or os.path.isjunction(folder):
        return False
    if not stat.S_ISREG(marker.st_mode) or time.time() - marker.st_mtime < LEFTOVER_SECONDS:
        return False
    if sys.platform != "win32":
        ours = top.st_uid == marker.st_uid == os.getuid()
        if not ours or top.st_mode & 0o022:  # or others could put things into it
            return False
    file = os.open(folder / MARKER, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    try:
        _lock(file)  # fails while its scan runs, however old it is
        os.lseek(file, 0, os.SEEK_SET)
        return os.read(file, len(_SIGN) + 1) == _SIGN
    finally:
        os.close(file)


def _delete(folder: Path) -> None:
    """Delete one of our folders, without following any link. The sign goes last: if something
    can't be deleted, a later start still knows the folder."""
    with os.scandir(folder) as entries:
        inside = [entry for entry in entries if entry.name != MARKER]
    for entry in inside:
        if entry.is_dir(follow_symlinks=False) and not entry.is_junction():
            shutil.rmtree(entry.path)  # it doesn't follow links or junctions either
        else:
            os.unlink(entry.path)  # for a link, only the link
    (folder / MARKER).unlink(missing_ok=True)
    folder.rmdir()
