"""Everything that touches the scanned repo's files or runs a program.

The scanned repo is treated as hostile. Keeping these operations in one module
means there is one place to audit.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from breaksec.models import Repo

MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 200_000_000
MAX_FILES = 20_000
SKIP_DIRS = {".git", "node_modules", ".next", ".venv", "dist", "build", "out", "coverage"}
CODE_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
TEXT_SUFFIXES = CODE_SUFFIXES | {".sql", ".json", ".toml", ".yml", ".yaml"}

# Control characters can move the cursor or recolour text in a terminal, and
# "bidi" characters can reorder it. Either could disguise what we print.
_UNSAFE_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


class UnsafePathError(RuntimeError):
    """A write was refused because the target is not a plain file inside the repo."""


def printable(text: str) -> str:
    """Make text from the scanned repo safe to print."""
    text = text.replace("\r\n", "\n")  # normal Windows line endings are harmless
    return _UNSAFE_CHARS.sub(lambda m: f"\\x{ord(m[0]):02x}", text)


def printable_name(path: str) -> str:
    """Like printable, for file names, which must also stay on one line."""
    return printable(path).replace("\n", "\\n").replace("\t", "\\t")


def _is_link(entry: os.DirEntry[str] | Path) -> bool:
    # A junction is Windows' other kind of folder link; is_symlink() misses it.
    return entry.is_symlink() or entry.is_junction()


def _walk(root: Path, warnings: list[str]) -> Iterator[tuple[str, os.DirEntry[str]]]:
    folders = [root]
    while folders:
        folder = folders.pop()
        try:
            with os.scandir(folder) as scan:
                entries = sorted(scan, key=lambda e: e.name)
        except OSError:
            warnings.append(f"could not open folder: {folder.relative_to(root).as_posix()}")
            continue
        for entry in entries:
            rel = Path(entry.path).relative_to(root).as_posix()
            if _is_link(entry):
                warnings.append(f"skipped link: {rel}")
            elif entry.is_dir(follow_symlinks=False):
                if entry.name not in SKIP_DIRS:
                    folders.append(Path(entry.path))
            elif entry.is_file(follow_symlinks=False):
                yield rel, entry


def _wanted(name: str) -> bool:
    return (
        Path(name).suffix.lower() in TEXT_SUFFIXES
        or name == ".gitignore"
        or name.startswith(".env")
        or name.endswith(".env")  # such as production.env
    )


def load_repo(path: Path) -> Repo:
    """Read the repo into memory, within fixed limits and without following links."""
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"not a folder: {root}")
    files: dict[str, str] = {}
    warnings: list[str] = []
    total = 0
    for rel, entry in _walk(root, warnings):
        if not _wanted(entry.name):
            continue
        if len(files) >= MAX_FILES or total >= MAX_TOTAL_BYTES:
            warnings.append("repo is too large: the remaining files were not scanned")
            break
        try:
            with open(entry.path, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
            if len(data) > MAX_FILE_BYTES:
                warnings.append(f"skipped, larger than {MAX_FILE_BYTES} bytes: {rel}")
                continue
            files[rel] = data.decode("utf-8")
            total += len(data)
        except (OSError, UnicodeDecodeError):
            warnings.append(f"skipped, not readable as UTF-8 text: {rel}")
    tracked = git_tracked_files(root)
    if tracked is None:
        warnings.append("could not ask Git which files are tracked")
    return Repo(root, files, tracked, tuple(warnings))


def write_file(repo: Repo, path: str, new_text: str) -> None:
    """Write one approved fix, refusing anything that is not a plain file in the repo."""
    target = repo.root / path
    if ".." in Path(path).parts or not target.resolve().is_relative_to(repo.root):
        raise UnsafePathError(f"outside the repo: {path}")
    for part in [target, *target.parents]:
        if part == repo.root:
            break
        if _is_link(part):
            raise UnsafePathError(f"goes through a link: {path}")
    # Refuse if the file is not what the user saw in the diff.
    on_disk = target.read_bytes() if target.exists() else None
    expected = repo.files[path].encode() if path in repo.files else None
    if on_disk != expected:
        raise UnsafePathError(f"changed since it was scanned: {path}")
    target.write_bytes(new_text.encode())


def find_program(name: str, forbidden: Path) -> str | None:
    """Find a program on PATH as an absolute path, never inside the scanned repo.

    We don't use a bare name because Windows also looks in the current folder,
    so a planted git.exe could run instead of the real one.
    """
    exe = f"{name}.exe" if sys.platform == "win32" else name
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if not folder or not Path(folder).is_absolute():
            continue
        candidate = (Path(folder) / exe).resolve()
        inside = candidate.is_relative_to(forbidden)
        if candidate.is_file() and os.access(candidate, os.X_OK) and not inside:
            return str(candidate)
    return None


def run_program(
    cmd: Sequence[str], cwd: Path, timeout: float, env: Mapping[str, str] | None = None
) -> tuple[int, bytes, bytes]:
    """Run a trusted program. On timeout, stop it and everything it started."""
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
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
        os.killpg(proc.pid, signal.SIGKILL)


def git_tracked_files(root: Path) -> frozenset[str] | None:
    """List tracked files without running anything the repo's Git config names."""
    git = find_program("git", root)
    if git is None:
        return None
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
    with tempfile.TemporaryDirectory() as empty:
        cmd = [git, "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={empty}"]
        cmd += ["-C", str(root), "ls-files", "-z"]
        try:
            code, out, _ = run_program(cmd, Path(empty), timeout=30, env=env)
        except (OSError, subprocess.TimeoutExpired):
            return None
    if code != 0:
        return None
    return frozenset(p for p in out.decode("utf-8", "replace").split("\0") if p)
