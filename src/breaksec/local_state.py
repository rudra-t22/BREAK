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
from contextlib import suppress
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


def _sign(key: bytes, content: object) -> bytes:
    """The content as JSON, after a signature that only this user's key can make."""
    payload = json.dumps(content, sort_keys=True).encode("ascii")
    data = hmac.new(key, payload, hashlib.sha256).hexdigest().encode() + b"\n" + payload
    if len(data) > LIMIT:
        raise ValueError("Too much to save")
    return data


def _verify(key: bytes, data: bytes) -> object:
    signature, _, payload = data.partition(b"\n")
    if not hmac.compare_digest(
        signature, hmac.new(key, payload, hashlib.sha256).hexdigest().encode()
    ):
        raise ValueError("Damaged data")
    return json.loads(payload)


def _write(home: Path, target: Path, data: bytes) -> None:
    """Write a new file first and then swap it in, so that the old one is never half gone."""
    with tempfile.NamedTemporaryFile(dir=home, delete_on_close=False) as stream:
        stream.write(data)
        stream.close()
        Path(stream.name).replace(target)


# What is saved with a dismissal: the reason. If BREAK only asked ("please check") at the time, it
# is {"question": reason}, because such a dismissal ends when BREAK is sure. Older versions always
# saved the reason alone, so what was dismissed with them stays hidden, as it did then.
Record = str | dict[str, str]


def reason_of(record: Record) -> str:
    return record if isinstance(record, str) else record["question"]


def _is_record(record: object) -> bool:
    if isinstance(record, dict) and set(record) == {"question"}:
        record = record["question"]
    return isinstance(record, str) and len(record) <= 240


def _parse(key: bytes, data: bytes) -> dict[str, dict[str, Record]]:
    projects = _verify(key, data)
    if not isinstance(projects, dict):
        raise ValueError("Invalid data")
    for project, records in projects.items():
        if not HEX.fullmatch(project) or not isinstance(records, dict):
            raise ValueError("Invalid project")
        for code, record in records.items():
            if not HEX.fullmatch(code) or not _is_record(record):
                raise ValueError("Invalid dismissal")
    return projects


@dataclass
class State:
    key: bytes
    project: str
    projects: dict[str, dict[str, Record]]
    original: bytes | None

    @property
    def records(self) -> dict[str, Record]:
        return self.projects.setdefault(self.project, {})

    def save(self, *roots: Path) -> None:
        home = _directory(*roots)
        target = home / "dismissals.dat"
        data = _sign(self.key, self.projects)
        lock = home / "editing"
        if lock.exists() and time.time() - lock.lstat().st_mtime > 60:
            lock.unlink()  # left behind by a save that was interrupted
        with lock.open("xb"):
            pass
        try:
            if _read(target, LIMIT) != self.original or _read(home / "key", 32) != self.key:
                raise ValueError("State changed while scanning")
            _write(home, target, data)
            self.original = data
        finally:
            lock.unlink(missing_ok=True)


def project_id(key: bytes, root: Path) -> str:
    return digest(key, "project", os.path.normcase(str(root.resolve())))


def _key(home: Path, *, signed: bool) -> bytes | None:
    """This user's key. It is made on the first run, when nothing is signed with one yet."""
    path = home / "key"
    for _ in range(20):
        key = _read(path, 32)
        if signed or (key is not None and len(key) == 32):
            return key  # a key that signed something is never replaced
        if key is None:
            own = lambda name, flags: os.open(name, flags, 0o600)  # noqa: E731
            with suppress(FileExistsError), open(path, "xb", opener=own) as stream:
                stream.write(secrets.token_bytes(32))
        else:
            time.sleep(0.05)  # another run may be writing it at this moment
    _write(home, path, secrets.token_bytes(32))  # left half made by a run that was killed
    return _read(path, 32)


def load(root: Path, *others: Path) -> State:
    home = _directory(root, *others)
    data = _read(home / "dismissals.dat", LIMIT)
    key = _key(home, signed=data is not None)
    if key is None or len(key) != 32:
        raise ValueError("Missing or damaged key")
    projects = _parse(key, data) if data is not None else {}
    return State(key, project_id(key, root), projects, data)


@dataclass(frozen=True)
class SavedScan:
    """What one scan found, for `scan --changed`."""

    when: int  # seconds since 1970
    codes: frozenset[str]  # the ID of every finding, also of the dismissed ones
    unchecked: frozenset[str] = frozenset()  # an ID per part that was not checked


MAX_SCANS = 5  # per project, each with other unchecked parts


def _scan_file(home: Path, project: str) -> Path:
    return home / f"scan-{project[:32]}.dat"


def load_scans(state: State, root: Path) -> list[SavedScan]:
    """The saved scans of this project, the newest first."""
    home = _directory(root)
    data = _read(_scan_file(home, state.project), LIMIT)
    if data is None:
        return []
    saved = _verify(state.key, data)
    # The project is part of the signed content, so a file can't be passed off as another's.
    if not isinstance(saved, dict) or saved.get("project") != state.project:
        raise ValueError("Invalid saved scan")
    return [
        SavedScan(int(when), frozenset(codes), frozenset(unchecked))
        for when, codes, unchecked in saved["scans"]
    ]


def save_scans(state: State, root: Path, scans: list[SavedScan]) -> None:
    home = _directory(root)
    target = _scan_file(home, state.project)
    _check(target)
    content = [[scan.when, sorted(scan.codes), sorted(scan.unchecked)] for scan in scans]
    _write(home, target, _sign(state.key, {"project": state.project, "scans": content}))


def move_scans(state: State, old: Path, new: Path) -> bool:
    """Take the saved scans along when a project moves. Were there any?"""
    scans = load_scans(state, old)
    if not scans:
        return False
    save_scans(State(state.key, project_id(state.key, new), {}, None), new, scans)
    _scan_file(_directory(old, new), state.project).unlink()
    return True
