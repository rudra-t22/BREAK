"""Run Semgrep with BREAK's own rules and turn its JSON into Findings.

Semgrep never sees the scanned repo. It gets a temporary folder of copies with
neutral names (f000000.tsx). So the repo's ignore files, odd file names and
links cannot hide code from Semgrep or attack it. If BREAK is killed, these copies stay behind, so
a later start deletes them: see scan_folder.

The work is cut into parts, and several Semgrep processes work on them at the same time. That
is much faster than one process with many threads. See _parts for how the work is cut.
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from breaksec.app_code import test_files
from breaksec.models import Finding, Label, Repo, ScanResult
from breaksec.processes import computer_memory as _memory
from breaksec.processes import run_program
from breaksec.rule_words import NEEDED
from breaksec.rule_words import may_have_amounts as may_have_amounts  # a test uses it from here
from breaksec.safety import (
    CODE_SUFFIXES,
    PAGE_SUFFIXES,
    PYTHON_SUFFIXES,
    script_of,
)

BLOCKED_BY_WINDOWS = 0xC0E90002  # what a program returns if Windows refuses to load it
START_BLOCKED_BY_WINDOWS = 4551  # the error if it may not even start
BLOCKED = (
    "Windows Smart App Control blocked a part of Semgrep, because it isn't signed and Windows "
    "doesn't know it. Nothing is wrong with your project. Try once more: it can take Windows a "
    "moment to recognise a new program"
)
RULES_DIR = Path(__file__).parent / "rules"
SCAN_TIMEOUT_SECONDS = 300  # for one part of the repo
TOTAL_TIMEOUT_SECONDS = 1_800  # for all parts together
# A part ends when it has this many bytes of code. A file counts once for each rule file that it
# needs. Small parts keep all processes busy until the end; every start takes half a second.
PART_BYTES, LARGE_PART_BYTES = 400_000, 4_000_000
SMALL_PART_BYTES = 25_000  # less is not worth a start
THREADS = 2  # per process
GIGABYTES = 2  # what one process may need: see --max-memory
MAX_RETRIES = 20  # parts that we cut in two after they failed
# Semgrep gives up on a file if one rule needs longer than this. Large files need more time.
RULE_SECONDS, LARGE_FILE_RULE_SECONDS = 10, 60
LARGE_FILE_BYTES = 100_000
MAX_NESTING = 1_000
# The folders for the copies of the code. Only what has this name and this file in it is ever
# deleted.
FOLDER_PREFIX = "breaksec-scan-"
_FOLDER_NAME = re.compile(FOLDER_PREFIX + r"[a-z0-9_]{8}")  # as tempfile makes them
MARKER = "made-by-breaksec"
_SIGN = b"BREAK made this folder for copies of scanned code. It is safe to delete.\n"
LEFTOVER_SECONDS = 24 * 60 * 60  # much longer than any scan
MAX_LEFTOVERS = 20  # for one start, so that a start never takes long


class SemgrepError(RuntimeError):
    """Semgrep did not finish, so its results cannot be trusted."""


class SemgrepUnusable(SemgrepError):
    """Semgrep can't run at all here, so trying the other parts makes no sense."""


def _semgrep_path() -> str:
    """Use the Semgrep installed next to this Python: the version we pinned."""
    exe = "semgrep.exe" if sys.platform == "win32" else "semgrep"
    # Next to Python in a virtual environment. Otherwise, Windows has a folder called Scripts.
    folders = (Path(sys.executable).parent, Path(sysconfig.get_path("scripts")))
    for folder in folders:
        if (folder / exe).is_file():
            return str(folder / exe)
    raise SemgrepUnusable(f"Semgrep not found in {folders[0]}. Install BREAK again.")


@dataclass(frozen=True)
class Part:
    """What one run of Semgrep does."""

    rules: list[Path]
    paths: list[str]
    rule_seconds: int = RULE_SECONDS


@lru_cache(maxsize=100)
def _as_json(rules: str) -> tuple[str, frozenset[str]]:
    """A rule file as JSON, and its languages. Semgrep's quick start can't read YAML's short
    forms (*name), so we write them out in full."""
    data = YAML(typ="safe", pure=True).load(rules)
    languages = {name for rule in data["rules"] for name in rule.get("languages", ())}
    return json.dumps(data), frozenset(languages)


def _read_rules(path: Path) -> tuple[str, frozenset[str]]:
    try:
        return _as_json(path.read_text("utf-8"))
    except (OSError, YAMLError, KeyError, TypeError) as error:
        raise SemgrepUnusable(f"BREAK's rules in {path.name} could not be read: {error}") from None


def _rules_for(path: str, text: str, languages: dict[Path, frozenset[str]]) -> list[Path]:
    """The rule files that can find something in this file. See rule_words.py."""
    ours = "python" if path.lower().endswith(".py") else "typescript"
    return [
        rule
        for rule, theirs in languages.items()
        if (ours in theirs or not theirs) and (rule.name not in NEEDED or NEEDED[rule.name](text))
    ]


def _parts(repo: Repo, code: list[str]) -> list[Part]:
    """Cut the work into parts.

    Files that need the same rules come together, so that no rule runs for nothing. The files
    with the slowest rules come first, so that at the end nobody waits for one slow part.
    """
    order = list(NEEDED)  # slowest first
    rules = sorted(
        RULES_DIR.rglob("*.yaml"),
        key=lambda rule: (order.index(rule.name) if rule.name in order else len(order), rule),
    )
    languages = {rule: _read_rules(rule)[1] for rule in rules}
    needs = {path: _rules_for(path, repo.files[path], languages) for path in code}
    size = {path: len(repo.files[path]) for path in code}

    work = sum(size[path] * len(needs[path]) for path in code)
    enough = work // (4 * _process_count())  # a few parts for each process

    def slowest_first(path: str) -> tuple[list[bool], int, str]:
        return [rule not in needs[path] for rule in rules], -size[path], path

    parts = []
    for large in (True, False):
        limit = LARGE_PART_BYTES if large else min(PART_BYTES, max(enough, SMALL_PART_BYTES))
        seconds = LARGE_FILE_RULE_SECONDS if large else RULE_SECONDS
        batch: list[str] = []
        total = 0
        for path in sorted(code, key=slowest_first):
            if (size[path] > LARGE_FILE_BYTES) != large:
                continue
            batch.append(path)
            total += size[path] * len(needs[path])
            if total > limit:
                parts.append(_part(batch, needs, rules, seconds))
                batch, total = [], 0
        if batch:
            parts.append(_part(batch, needs, rules, seconds))
    return parts


def _part(paths: list[str], needs: dict[str, list[Path]], rules: list[Path], seconds: int) -> Part:
    return Part([r for r in rules if any(r in needs[p] for p in paths)], paths, seconds)


def _process_count() -> int:
    """How many runs of Semgrep at once. Half of the memory stays free for other programs."""
    cores = os.process_cpu_count() if sys.version_info >= (3, 13) else os.cpu_count()
    return max(1, min((cores or 1) // THREADS, _memory() // 2 // GIGABYTES))


@contextmanager
def scan_folder() -> Iterator[Path]:
    """A new temporary folder for copies of the code. First deletes what killed scans left."""
    with suppress(Exception):  # tidying up must never stop a scan
        _delete_leftovers(Path(tempfile.gettempdir()))
    folder = Path(tempfile.mkdtemp(prefix=FOLDER_PREFIX))  # only for this user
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
    """Delete the folders of scans that were killed. Other users can also write to the temporary
    folder, so everything is checked, and whatever is unexpected stays."""
    # Windows has no simple way to ask whose a folder is. In the user's own folder, where the
    # temporary folder normally is, nobody else can write. Some programs move it to a shared one.
    if sys.platform == "win32" and not temp.resolve().is_relative_to(Path.home().resolve()):
        return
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


def _is_page(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in PAGE_SUFFIXES


def run_semgrep(
    repo: Repo,
    tell: Callable[[str], None] = lambda text: None,
    tests: frozenset[str] | None = None,
) -> ScanResult:
    """Run all code rules. `tell` gets a short progress text. `tests` are the files to leave out."""
    tests = test_files(repo) if tests is None else tests
    # The rules see only the scripts of .vue pages and the like, as TypeScript.
    pages = {p: script_of(p, t) for p, t in repo.files.items() if _is_page(p)}
    pages = {p: t for p, t in pages.items() if t.strip()}
    repo = replace(repo, files={**repo.files, **pages})
    suffixes = CODE_SUFFIXES | PYTHON_SUFFIXES
    code = [p for p in repo.files if p in pages or PurePosixPath(p).suffix.lower() in suffixes]
    # Tests never reach visitors, and a .d.ts file describes types and holds no code that runs.
    code = [p for p in code if not (p in tests or p.lower().endswith(".d.ts"))]
    # Thousands of brackets inside each other would keep Semgrep busy until the time limit.
    unparsed = frozenset(p for p in code if _is_too_deep(repo.files[p]))
    code = [p for p in code if p not in unparsed]
    if not code:
        return ScanResult([], parse_warnings(unparsed), unparsed)
    # Many projects hold copies of one file. Scan it once, and report it for every copy.
    copies: dict[tuple[str, str], list[str]] = {}
    for path in sorted(code):
        copies.setdefault((_neutral_suffix(path), repo.files[path]), []).append(path)
    same = {paths[0]: paths for paths in copies.values()}
    results, failed = _run_parts(repo, _parts(repo, list(same)), len(code), tell)

    findings = [replace(f, path=path) for r in results for f in r.findings for path in same[f.path]]
    findings.sort(key=lambda f: (f.path, f.start, f.end, f.rule_id))
    unparsed |= {path for r in results for first in r.unparsed for path in same[first]}
    problems = {w for r in results for w in set(r.warnings) - set(parse_warnings(r.unparsed))}
    for part, error in failed:
        paths = sorted(path for first in part.paths for path in same[first])
        problems.add(
            f"NOT CHECKED: the code rules did not finish for {len(paths)} file(s), "
            f"such as {paths[0]}: {error}"
        )
    warnings = [*parse_warnings(unparsed), *sorted(problems)]
    return ScanResult(findings, warnings, unparsed, tuple(findings))


def _run_parts(
    repo: Repo, parts: list[Part], files: int, tell: Callable[[str], None]
) -> tuple[list[ScanResult], list[tuple[Part, SemgrepError]]]:
    """Run all parts, several at once. Returns the results, and the parts that failed."""
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    todo: queue.SimpleQueue[Part] = queue.SimpleQueue()
    done: queue.SimpleQueue[tuple[Part, ScanResult | Exception]] = queue.SimpleQueue()
    stopped = threading.Event()

    def work(folder: Path) -> None:
        while not stopped.is_set():
            try:
                part = todo.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                done.put((part, _run_part(repo, part, deadline, folder)))
            except Exception as error:  # noqa: BLE001 - the main thread raises or reports it
                done.put((part, error))

    for part in parts:
        todo.put(part)
    waiting = len(parts)
    bytes_left = total = sum(_bytes(repo, part) for part in parts) or 1
    retries = 0
    results: list[ScanResult] = []
    failed: list[tuple[Part, SemgrepError]] = []
    with scan_folder() as folder:
        # "daemon": after Ctrl+C, BREAK ends without waiting for them, and Semgrep ends with it.
        threads = [
            threading.Thread(target=work, args=(folder,), daemon=True)
            for _ in range(min(_process_count(), len(parts)))
        ]
        try:
            for thread in threads:
                thread.start()
            while waiting:
                tell(f"Scanning {files:,} files... {100 - 100 * bytes_left // total}%")
                try:
                    part, answer = done.get(timeout=0.2)  # without a limit, Ctrl+C has to wait
                except queue.Empty:
                    continue
                waiting -= 1
                if isinstance(answer, ScanResult):
                    results.append(answer)
                elif isinstance(answer, SemgrepUnusable) or not isinstance(answer, SemgrepError):
                    raise answer
                elif len(part.paths) > 1 and retries < MAX_RETRIES and time.monotonic() < deadline:
                    # One bad file must not lose the others: try each half again.
                    retries += 1
                    waiting += 2
                    middle = len(part.paths) // 2
                    todo.put(replace(part, paths=part.paths[:middle]))
                    todo.put(replace(part, paths=part.paths[middle:]))
                    continue
                else:
                    failed.append((part, answer))
                bytes_left -= _bytes(repo, part)
        finally:
            stopped.set()
            # Ctrl+C also reaches Semgrep. Wait a moment, so that the copies can be deleted.
            patience = time.monotonic() + 3
            for thread in threads:
                if thread.is_alive():
                    thread.join(max(patience - time.monotonic(), 0))
    if failed and not results:
        raise failed[0][1]
    return results, failed


def _bytes(repo: Repo, part: Part) -> int:
    return sum(len(repo.files[path]) for path in part.paths) * len(part.rules)


def _neutral_suffix(path: str) -> str:
    return ".ts" if _is_page(path) else PurePosixPath(path).suffix.lower()


def _run_part(repo: Repo, part: Part, deadline: float, folder: Path) -> ScanResult:
    with tempfile.TemporaryDirectory(dir=folder, ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        src = work / "src"
        src.mkdir()
        # An empty ignore file replaces Semgrep's defaults, which skip tests/ and more.
        (src / ".semgrepignore").touch()
        real_path = {}
        for i, path in enumerate(part.paths):
            name = f"f{i:06}{_neutral_suffix(path)}"
            (src / name).write_bytes(repo.files[path].encode())
            real_path[name] = path
        return parse_output(_run(work, part, deadline), repo, real_path)


def _is_too_deep(text: str) -> bool:
    depth = 0
    for bracket in re.finditer(r"[(\[{]|[)\]}]", text):
        depth += 1 if bracket[0] in "([{" else -1
        if depth > MAX_NESTING:
            return True
    return False


def _environment(semgrep: str, work: Path) -> dict[str, str]:
    """Semgrep starts its helper `pysemgrep` by name, so PATH decides which one runs. A fake one,
    for example in the scanned project's own .venv, could answer "nothing found". So PATH only
    has the folder of our Semgrep and the system's own programs."""
    if sys.platform == "win32":
        system = [str(Path(os.environ["SYSTEMROOT"]) / "System32")]
    else:
        system = ["/usr/bin", "/bin"]
    # PYTHONPATH and similar settings could make Semgrep load other code too.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SEMGREP_", "PYTHON"))}
    return env | {
        "PATH": os.pathsep.join([str(Path(semgrep).parent), *system]),
        "SEMGREP_SETTINGS_FILE": str(work / "settings.yml"),
        "PYTHONUTF8": "1",
    }


def _run(work: Path, part: Part, deadline: float) -> dict[str, Any]:
    semgrep = _semgrep_path()
    cmd = [semgrep, "scan", "--json", "--quiet", f"--timeout={part.rule_seconds}"]
    # The new start of Semgrep: half a second instead of three. The engine is the same.
    cmd += ["--experimental", f"--jobs={THREADS}"]
    for number, rule in enumerate(part.rules):
        copy = work / f"{number}-{rule.name}"
        copy.write_text(_read_rules(rule)[0], "utf-8")
        cmd += ["--config", str(copy)]
    cmd += ["--metrics=off", "--disable-version-check"]  # no network use
    cmd += ["--disable-nosem"]  # a comment in the repo must not hide a finding
    cmd += ["--no-git-ignore", "--no-rewrite-rule-ids", "--max-target-bytes=0"]
    cmd += ["--max-memory=2000", "src"]  # megabytes
    seconds = min(SCAN_TIMEOUT_SECONDS, max(deadline - time.monotonic(), 0))
    if not seconds:
        raise SemgrepError(f"no time left after {TOTAL_TIMEOUT_SECONDS} seconds in total")
    try:
        status, out, err = run_program(cmd, work, seconds, _environment(semgrep, work))
    except subprocess.TimeoutExpired:
        raise SemgrepError(f"stopped after {seconds:.0f} seconds") from None
    except OSError as error:
        if getattr(error, "winerror", None) == START_BLOCKED_BY_WINDOWS:
            raise SemgrepUnusable(BLOCKED) from None
        raise SemgrepUnusable(f"Semgrep could not start ({error}). Install BREAK again.") from None
    if status & 0xFFFFFFFF == BLOCKED_BY_WINDOWS:
        raise SemgrepUnusable(BLOCKED)
    if status != 0:
        details = (err or out).decode("utf-8", "replace")[-2000:]
        raise SemgrepError(f"Semgrep exited with status {status}: {details}")
    try:
        return json.loads(out)
    except ValueError:
        raise SemgrepError("Semgrep's answer could not be read") from None


def parse_output(data: dict[str, Any], repo: Repo, real_path: dict[str, str]) -> ScanResult:
    def original(path: str) -> str:
        return real_path[Path(path).name]

    findings = []
    for r in data["results"]:
        path, meta = original(r["path"]), r["extra"]["metadata"]
        raw = repo.files[path].encode()
        findings.append(
            Finding(
                rule_id=r["check_id"],
                path=path,
                line=r["start"]["line"],
                message=r["extra"]["message"].strip(),
                guidance=meta["guidance"].strip(),
                label=Label(meta["label"]),
                cwe=meta["cwe"],
                owasp=meta["owasp"],
                # Semgrep counts bytes; Python strings count characters.
                start=len(raw[: r["start"]["offset"]].decode()),
                end=len(raw[: r["end"]["offset"]].decode()),
            )
        )
    unparsed = frozenset(original(e["path"]) for e in data["errors"] if e.get("path"))
    warnings = parse_warnings(unparsed)
    if any(not e.get("path") for e in data["errors"]):
        warnings.append("Semgrep reported a problem without saying in which file")
    return ScanResult(findings, warnings, unparsed, tuple(findings))


def parse_warnings(unparsed: frozenset[str]) -> list[str]:
    return [f"not fully analysed (syntax error or limit): {p}" for p in sorted(unparsed)]
