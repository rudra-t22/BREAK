"""Private, bounded storage for BREAK's per-user decisions."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

LIMIT = 2_000_000
HEX = re.compile("[0-9a-f]{64}")
WARNING = "Cannot trust saved dismissals. Showing all findings. Check BREAK's local data folder."


def folder() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", "")) / "breaksec-data"
    return Path.home() / ".local" / "state" / "breaksec"


def _check(path: Path, *, directory: bool = False) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or path.is_junction():
        raise ValueError("Unexpected link")
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Expected a directory")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Unexpected data file")


def _directory(*roots: Path) -> Path:
    home = folder()
    if not home.is_absolute() or ".." in home.parts:
        raise ValueError("Invalid data folder")
    # Never accept state from inside a project, even when scanning a parent folder.
    for root in roots:
        if home.is_relative_to(root.resolve()):
            raise ValueError("Data folder inside scanned project")
    for parent in [*reversed(home.parents), home]:
        _check(parent, directory=True)
    if any(home.resolve().is_relative_to(root.resolve()) for root in roots):
        raise ValueError("Data folder inside scanned project")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt" and (home.stat().st_uid != os.getuid() or home.stat().st_mode & 0o077):
        raise ValueError("Expected a private directory")
    return home


def _read(path: Path, limit: int) -> bytes | None:
    _check(path)
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except FileNotFoundError:
        return None
    if len(data) > limit:
        raise ValueError("Data file too large")
    return data


def digest(key: bytes, *parts: str) -> str:
    """JSON keeps the boundaries between fields unambiguous."""
    return hmac.digest(key, json.dumps(parts).encode("ascii"), "sha256").hex()


def _parse(key: bytes, data: bytes) -> dict[str, dict[str, str]]:
    signature, _, payload = data.partition(b"\n")
    if not hmac.compare_digest(
        signature, hmac.new(key, payload, hashlib.sha256).hexdigest().encode()
    ):
        raise ValueError("Damaged data")
    projects = json.loads(payload)
    if not isinstance(projects, dict):
        raise ValueError("Invalid data")
    for project, records in projects.items():
        if not HEX.fullmatch(project) or not isinstance(records, dict):
            raise ValueError("Invalid project")
        for code, reason in records.items():
            if not HEX.fullmatch(code) or not isinstance(reason, str) or len(reason) > 240:
                raise ValueError("Invalid dismissal")
    return projects


@dataclass
class State:
    key: bytes
    project: str
    projects: dict[str, dict[str, str]]
    original: bytes | None

    @property
    def records(self) -> dict[str, str]:
        return self.projects.setdefault(self.project, {})

    def save(self, *roots: Path) -> None:
        home = _directory(*roots)
        target = home / "dismissals.dat"
        payload = json.dumps(self.projects, sort_keys=True).encode("ascii")
        signature = hmac.new(self.key, payload, hashlib.sha256).hexdigest().encode()
        data = signature + b"\n" + payload
        if len(data) > LIMIT:
            raise ValueError("Too many dismissals")
        lock = home / "editing"
        if lock.exists() and time.time() - lock.lstat().st_mtime > 60:
            lock.unlink()  # left behind by a save that was interrupted
        with lock.open("xb"):
            pass
        try:
            if _read(target, LIMIT) != self.original or _read(home / "key", 32) != self.key:
                raise ValueError("State changed while scanning")
            with tempfile.NamedTemporaryFile(dir=home, delete_on_close=False) as stream:
                stream.write(data)
                stream.close()
                Path(stream.name).replace(target)
            self.original = data
        finally:
            lock.unlink(missing_ok=True)


def project_id(key: bytes, root: Path) -> str:
    return digest(key, "project", os.path.normcase(str(root.resolve())))


def load(root: Path, *others: Path) -> State:
    home = _directory(root, *others)
    data = _read(home / "dismissals.dat", LIMIT)
    path = home / "key"
    key = _read(path, 32)
    if key is None and data is None:
        key = secrets.token_bytes(32)
        with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
            stream.write(key)
    if key is None or len(key) != 32:
        raise ValueError("Missing or damaged key")
    projects = _parse(key, data) if data is not None else {}
    return State(key, project_id(key, root), projects, data)
