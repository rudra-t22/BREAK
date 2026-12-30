"""Everything that touches the scanned repo's files or finds a program to run.

The scanned repo is treated as hostile. Keeping these operations in one module
means there is one place to audit. processes.py runs the programs.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from collections import Counter
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from breaksec.languages import LANGUAGES, MANIFESTS
from breaksec.models import Repo
from breaksec.processes import run_program
from breaksec.temp_copies import scan_folder

MAX_FILE_BYTES = 1_000_000
# Above this size, a file with very long lines is a library or a build result that a program
# wrote. It can keep Semgrep busy for minutes, and nobody would fix it by hand.
MAX_COMPRESSED_BYTES = 200_000
COMPRESSED_LINE = 200  # characters per line, on average
MAX_INDEX_BYTES = 50_000_000
MAX_TOTAL_BYTES = 100_000_000
MAX_FILES = 50_000
MAX_PATH_CHARS = 4_096
SKIP_DIRS = {".git", "node_modules", ".next", ".venv"}
# app/test/page.tsx is a real page, so a folder called "test" counts only outside app/ and pages/.
_TEST_CODE = re.compile(
    r"\.(?:test|spec|stories|cy)\.\w+$|(?:^|/)(?:__tests__|__mocks__)/"
    r"|^(?!(?:.*/)?(?:app|pages|routes|api|functions|modules|features)/)(?:.*/)?(?:tests?|fixtures|seeds?|e2e|playwright|cypress)/"
)
# Usually generated, but app/build/page.tsx is a real Next.js page. So these are
# skipped only if Git tracks other files but nothing in them.
GENERATED_DIRS = {"dist", "build", "out", "coverage"}
# Made by tools, and full of copies of libraries. Skipped unless Git tracks something in them.
CACHE_DIRS = {".vite", ".cache", ".turbo", ".parcel-cache", ".svelte-kit", ".nuxt", ".output"}
CACHE_DIRS |= {".vercel", ".netlify", ".expo", ".angular", ".wrangler", ".yarn", ".pnpm-store"}
CACHE_DIRS |= {".pytest_cache", ".ruff_cache", ".mypy_cache", ".tox"}
_VITE_CACHE = re.compile(r"deps_temp_[0-9a-f]{8}")  # copies that Vite left behind
MAX_ENTRIES = 200_000  # files that we look at before we choose
CODE_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
PYTHON_SUFFIXES = {".py"}
PAGE_SUFFIXES = {".vue", ".svelte", ".astro", ".html"}  # pages with code inside them
TEXT_SUFFIXES = CODE_SUFFIXES | PYTHON_SUFFIXES | PAGE_SUFFIXES | {".sql", ".prisma", ".rules"}

# Unicode categories for control, formatting (invisible or reordering), broken and
# line-separator characters. In a terminal they could disguise what we print.
_UNSAFE_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}
# Characters that look like nothing, although Unicode calls them letters, symbols or marks.
_INVISIBLE = re.compile("[\u115f\u1160\u2800\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")


class UnsafePathError(RuntimeError):
    """A write was refused because the target is not a plain file inside the repo."""


def printable(text: str) -> str:
    """Make text from the scanned repo safe to print."""
    text = text.replace("\r\n", "\n")  # normal Windows line endings are harmless
    return "".join(
        c
        if c in "\n\t"
        or (unicodedata.category(c) not in _UNSAFE_CATEGORIES and not _INVISIBLE.match(c))
        else f"\\x{ord(c):02x}"
        for c in text
    )


def printable_name(path: str) -> str:
    """Like printable, for file names, which must also stay on one line.

    Many spaces could push the rest of a name to the next row, where it looks like our text.
    """
    name = printable(path).replace("\n", "\\n").replace("\t", "\\t")
    return re.sub(r"\s{2,}", lambda spaces: "\\x20" * len(spaces[0]), name)


def _is_link(entry: os.DirEntry[str] | Path) -> bool:
    # A junction is Windows' other kind of folder link; is_symlink() misses it.
    return entry.is_symlink() or entry.is_junction()


def _walk(
    root: Path, tracked: frozenset[str] | None, warnings: list[str], skipped: list[str]
) -> Iterator[tuple[str, os.DirEntry[str]]]:
    # In lower case: Windows makes one folder of Git's SRC/ and src/. This way we rather read more.
    parents = {str(p).lower() for path in tracked or () for p in PurePosixPath(path).parents}
    folders = [root]
    seen = 0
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
            seen += 1
            if seen > MAX_ENTRIES:
                warnings.append("repo has too many files: the remaining ones were not scanned")
                return
            if entry.name == ".git" and folder != root:
                inner = printable_name(folder.relative_to(root).as_posix())
                warnings.append(f"{inner} is a Git repo of its own. Scan it separately as well")
            if any(unicodedata.category(c) in {"Cc", "Cs"} for c in entry.name):
                # A line break in a name could add lines to a patch file.
                warnings.append(f"skipped, unsafe characters in name: {rel}")
            elif _is_link(entry):
                warnings.append(f"skipped link: {rel}")
            elif entry.is_dir(follow_symlinks=False):
                generated = entry.name in GENERATED_DIRS and bool(tracked)
                # Below app/ or pages/, a folder called build is a page, even if untracked.
                generated = generated and not {"app", "pages"} & set(rel.split("/"))
                generated = generated or _is_cache(entry, bool(tracked))
                if entry.name in SKIP_DIRS:
                    continue  # everybody knows that these hold no code of the project
                if not generated or rel.lower() in parents:
                    folders.append(Path(entry.path))
                elif _holds_code(Path(entry.path)):
                    skipped.append(rel)
            elif entry.is_file(follow_symlinks=False):
                yield rel, entry


def _is_cache(folder: os.DirEntry[str], has_git: bool) -> bool:
    """A folder where a tool keeps its own files, such as .vite or .shell-check."""
    name = folder.name
    if name in CACHE_DIRS or _VITE_CACHE.fullmatch(name):
        return True
    vite = Path(folder.path, "_metadata.json")
    if name == "deps" and not _is_link(vite) and vite.is_file():
        return True  # Vite's copies of the packages that the app uses
    # Without Git we can't tell a cache from real code that somebody hides in .code/.
    return name.startswith(".") and has_git


def _holds_code(folder: Path) -> bool:
    """Is there code in it? Looks at the first files only: a cache can have thousands."""
    folders, looked = [folder], 0
    while folders:
        try:
            with os.scandir(folders.pop()) as scan:
                for entry in scan:
                    looked += 1
                    if looked > 500:
                        return True  # we don't know, so rather mention it
                    if _is_link(entry):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        folders.append(Path(entry.path))
                    elif Path(entry.name).suffix.lower() in TEXT_SUFFIXES:
                        return True
        except OSError:
            return True
    return False


def _wanted(name: str) -> bool:
    name = name.lower()  # Windows and macOS treat .ENV and .env as the same file
    return (
        Path(name).suffix in TEXT_SUFFIXES
        or name in {".gitignore", "package.json", "firebase.json", "database.rules.json"}
        or name.startswith(".env")
        or name.endswith(".env")  # such as production.env
    )


def _is_skipped_code(path: str) -> bool:
    *folders, name = path.lower().split("/")
    is_code = _wanted(name) and name not in {".gitignore", "package.json"}
    return is_code and not SKIP_DIRS.isdisjoint(folders)


_SERVER_FOLDER = re.compile(r"(?:^|/)(?:api|server|backend|functions)/")
_SCRIPT = re.compile(r"(?i)<script\b[^>]{0,500}>")
_SCRIPT_END = re.compile(r"(?i)</script\s*+>")
_FRONT_MATTER = re.compile(
    r"\ufeff?\s{0,99}---[ \t]{0,99}\r?\n(.*?)\n---", re.DOTALL
)  # Astro's code that runs on the server


def script_of(path: str, text: str) -> str:
    """Only the JavaScript of a .vue, .svelte, .astro or .html page.

    Everything else becomes spaces, so that lines and positions stay the same.
    """
    kept = []
    if path.lower().endswith(".astro") and (front := _FRONT_MATTER.match(text)):
        kept.append(front.span(1))
    opening = _SCRIPT.search(text)
    while opening and (closing := _SCRIPT_END.search(text, opening.end())):
        kept.append((opening.end(), closing.start()))
        opening = _SCRIPT.search(text, closing.end())
    pieces, done = [], 0
    for start, end in kept:
        if start >= done:
            pieces += [re.sub(r"[^\n]", " ", text[done:start]), text[start:end]]
            done = end
    return "".join([*pieces, re.sub(r"[^\n]", " ", text[done:])])


def is_test_code(path: str) -> bool:
    return bool(_TEST_CODE.search(path))


def _is_compressed(data: bytes) -> bool:
    lines = data.count(b"\n") + 1
    return len(data) > MAX_COMPRESSED_BYTES and len(data) / lines > COMPRESSED_LINE


def load_repo(path: Path) -> Repo:
    """Read the repo into memory, within fixed limits and without following links."""
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"not a folder: {root}")
    files: dict[str, str] = {}
    warnings: list[str] = []
    tracked = git_tracked_files(root)
    if tracked is None:
        why = _why_untracked(root)
        warnings.append(f"could not read which files Git tracks, so that was not checked{why}")
    if any(_is_skipped_code(p) for p in tracked or ()):
        names = ", ".join(sorted(SKIP_DIRS - {".git"}))
        warnings.append(f"Git tracks code in a folder that BREAK skips ({names})")
    total = 0
    too_large = []
    languages: Counter[str] = Counter()
    language_apps = set()
    skipped: list[str] = []
    entries = list(_walk(root, tracked, warnings, skipped))
    if tracked:  # the project's own files first, in case the limits stop us
        entries.sort(key=lambda item: item[0] not in tracked)
    for rel, entry in entries:
        if language := LANGUAGES.get(Path(entry.name).suffix.lower()):
            languages[language] += 1
            if _SERVER_FOLDER.search(rel):  # api/pay.php can be the whole backend
                language_apps.add(language)
        if language := MANIFESTS.get(entry.name.lower()):
            language_apps.add(language)
        if not _wanted(entry.name):
            continue
        if len(files) >= MAX_FILES or total >= MAX_TOTAL_BYTES:
            warnings.append("repo is too large: the remaining files were not scanned")
            break
        try:
            with open(entry.path, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
            if len(data) > MAX_FILE_BYTES or _is_compressed(data):
                too_large.append(rel)
                continue
            text = data.decode("utf-8")
            if rel.lower().endswith(".json"):
                # Windows PowerShell and some editors put an invisible mark at the start, and
                # then the JSON can't be read. BREAK never changes a JSON file, so it can go.
                text = text.removeprefix("\ufeff")
            files[rel] = text
            total += len(data)
            if re.search(rb"\r(?!\n)", data):
                # Some programs end a line here and others don't, which can hide code from us.
                warnings.append(f"not fully checked, unusual line breaks: {rel}")
        except (OSError, UnicodeDecodeError):
            warnings.append(f"skipped, not readable as UTF-8 text: {rel}")
    if too_large:
        names = ", ".join(too_large[:3]) + (", ..." if len(too_large) > 3 else "")
        warnings.append(f"skipped {len(too_large)} very large or compressed file(s): {names}")
    apps = frozenset(language_apps)
    return Repo(root, files, tracked, tuple(warnings), languages, apps, tuple(skipped))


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
    # Write a new file and swap it in. Writing into the old file would also change
    # any file outside the repo that is a hard link to it.
    fd, temporary = tempfile.mkstemp(dir=target.parent)
    try:
        with open(fd, "wb") as fh:
            fh.write(new_text.encode())
        if on_disk is None:
            os.chmod(temporary, 0o644)
        else:
            shutil.copymode(target, temporary)
        os.replace(temporary, target)
    except BaseException:
        os.chmod(temporary, 0o600)  # Windows can't delete a read-only file
        os.unlink(temporary)
        raise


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


def _git_top(root: Path) -> Path | None:
    """The folder of the Git repo that root is in, or None."""
    return next((p for p in [root, *root.parents] if os.path.lexists(p / ".git")), None)


def _why_untracked(root: Path) -> str:
    """The usual reasons why git_tracked_files gives up, for the warning."""
    if (top := _git_top(root)) is None:
        return ""
    dot_git, index = top / ".git", top / ".git" / "index"
    if not _is_link(dot_git) and dot_git.is_file():
        return (
            " (this is a Git worktree or submodule: its .git is a file that points to another "
            "folder, which BREAK does not follow)"
        )
    if _is_link(dot_git) or _is_link(index) or not index.is_file():
        return ""
    try:
        data = _read_limited(index, MAX_INDEX_BYTES)
    except (OSError, ValueError):
        return ""
    if _is_readable_index(data):
        return ""
    return (
        " (Git's list of files has a format that BREAK does not read, as with index.skipHash, "
        "index version 4 or SHA-256 repos)"
    )


def _is_readable_index(data: bytes) -> bool:
    # An ordinary index ends with a SHA-1 of the rest. In a SHA-256 repo it doesn't, and Git
    # would read nonsense. Version 4 is compressed: a tiny file could fill our memory.
    version = int.from_bytes(data[4:8], "big")
    checksum = hashlib.sha1(data[:-20], usedforsecurity=False).digest()
    return version in (2, 3) and checksum == data[-20:]


def git_tracked_files(root: Path) -> frozenset[str] | None:
    """List the files Git tracks under root. None means we could not find out.

    A repo's Git config can make Git run commands or open network paths. So Git never
    runs in the scanned repo: we copy only its index, the list of tracked files, into
    an empty Git folder of our own.
    """
    top = _git_top(root)
    if top is None:
        return frozenset()  # not a Git repo, so nothing is tracked
    git = find_program("git", top)  # the whole repo is untrusted, also if we scan one folder
    if git is None:
        return None
    dot_git = top / ".git"
    index = dot_git / "index"
    # A link, or a .git file instead of a folder, can point anywhere, even to another
    # computer. So check for a link before anything that would follow it.
    if _is_link(dot_git) or not dot_git.is_dir() or _is_link(index):
        return None
    if not index.is_file():
        heads = dot_git / "refs" / "heads"
        if any(map(_is_link, [dot_git / "refs", heads, dot_git / "packed-refs"])):
            return None
        has_commits = (dot_git / "packed-refs").exists() or any(heads.rglob("*"))
        return None if has_commits else frozenset()  # empty: a new repo, nothing added yet
    try:
        data = _read_limited(index, MAX_INDEX_BYTES)
    except (OSError, ValueError):
        return None
    if not _is_readable_index(data):
        return None
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0"}
    with scan_folder(root) as tmp:
        ours = tmp / ".git"
        (ours / "objects").mkdir(parents=True)
        (ours / "refs").mkdir()
        (ours / "HEAD").write_text("ref: refs/heads/main\n")
        (ours / "index").write_bytes(data)
        cmd = [git, "-c", "core.fsmonitor=false", f"--git-dir={ours}", f"--work-tree={tmp}"]
        try:
            code, out, err = run_program([*cmd, "ls-files", "-z"], tmp, 30, env)
        except (OSError, subprocess.TimeoutExpired):
            return None
    # Git can print an error, leave files out, and still report success.
    if code != 0 or err:
        return None
    prefix = "" if root == top else root.relative_to(top).as_posix() + "/"
    paths = out.decode("utf-8", "replace").split("\0")
    if any(len(p) > MAX_PATH_CHARS for p in paths):
        return None
    return frozenset(p.removeprefix(prefix) for p in paths if p and p.startswith(prefix))


def _read_limited(path: Path, limit: int) -> bytes:
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"too large: {path}")
    return data
