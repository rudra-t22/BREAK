"""Recognise a finding again: to hide the dismissed ones, and for `scan --changed` the older ones.

No source text and no line numbers are saved."""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import asdict, dataclass, fields, replace

from breaksec import local_state
from breaksec.local_state import SavedScan, State, digest
from breaksec.models import Finding, Label, Repo, ScanResult

WHOLE_FILE = {"breaksec.t14.firebase-rules-not-checked", "breaksec.t14.sql-not-checked"}


MAX_BLOCK_LINES = 2_000  # these two keep a hostile file with 1,000 findings quick
MAX_BLOCK_CHARS = 100_000


def _block(lines: list[str], number: int) -> str | None:
    """The line plus everything indented under it: a function's first line and its body.

    None if that is too long. Then the whole file counts, so every change brings the finding back.
    """
    first = lines[number - 1]
    indent = len(first) - len(first.lstrip())
    end, size = number, len(first)
    while end < len(lines):
        line = lines[end]
        size += len(line)
        if end - number >= MAX_BLOCK_LINES or size > MAX_BLOCK_CHARS:
            return None
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        end += 1
    return "\n".join([first.strip(), *lines[number:end]]).rstrip()


def fingerprints(repo: Repo, findings: list[Finding], key: bytes) -> list[str]:
    """Return one private ID per finding. Empty means we cannot identify it safely."""
    result = [""] * len(findings)
    by_file = defaultdict(list)
    for i, f in enumerate(findings):
        by_file[f.path].append(i)
    for path, indices in by_file.items():
        text = repo.files.get(path)
        if text is None:
            continue
        lines = text.split("\n")
        context = {}
        groups = defaultdict(list)
        line_ids = {}
        whole_file = ""
        for i in indices:
            f = findings[i]
            if f.rule_id.startswith("breaksec.t13.") or f.rule_id in WHOLE_FILE:
                code = text
            elif 0 <= f.start < f.end <= len(text):
                code = text[f.start : f.end]
            elif f.start == f.end == 0 and 1 <= f.line <= len(lines):
                if f.line not in line_ids:
                    code = _block(lines, f.line)
                    if code is None:
                        whole_file = whole_file or digest(key, "file", text)
                        code = whole_file
                    line_ids[f.line] = digest(key, "line", code) if code else ""
                code = line_ids[f.line]
                if not code:
                    continue
            else:
                continue
            # Dismissed as "everyone can read this"? Then it comes back if the door deletes later.
            does = [f.does] if f.does else []
            groups[digest(key, "finding", f.rule_id, path, code, *does)].append(i)
        for identity, matches in groups.items():
            if len(matches) == 1:
                result[matches[0]] = identity
                continue
            # Bind duplicates to their ordered surroundings. If one is removed or
            # edited, don't silently transfer its dismissal to the next one.
            ordered = sorted(matches, key=lambda i: (findings[i].line, findings[i].start))
            contexts = []
            for i in ordered:
                line = findings[i].line
                if line not in context:
                    nearby = lines[max(0, line - 2) : line + 1]
                    context[line] = digest(key, *nearby)
                contexts.append(context[line])
            batch = digest(key, identity, *contexts)
            for number, i in enumerate(ordered):
                result[i] = digest(key, batch, str(number))
    return result


def short_ids(codes: list[str]) -> dict[str, str]:
    """Use the full ID on a prefix collision. Never guess between candidates."""
    unique = set(codes) - {""}
    counts = Counter(code[:8] for code in unique)
    return {code: code[:8] if counts[code[:8]] == 1 else code for code in unique}


@dataclass(frozen=True)
class Tagged(Finding):
    id: str = ""


def badge(finding: Finding) -> str:
    if isinstance(finding, Tagged) and finding.id:
        return f"  [{finding.id}]"
    return ""


@dataclass(frozen=True)
class View(ScanResult):
    """What is shown of a scan."""

    dismissed: int = 0
    changed: bool = False  # made by `scan --changed`
    since: int | None = None  # when the scan that we compare with was made
    older: int = 0  # not dismissed, but already there in that scan


def is_hidden(finding: Finding, code: str, state: State) -> bool:
    """Is it dismissed? A question that was dismissed comes back when BREAK is sure about it: then
    something else has changed, such as the check in another file that made it a question."""
    record = state.records.get(code)
    return isinstance(record, str) or bool(record) and finding.label is Label.MANUAL_CHECK


def _in_scan(finding: Finding, code: str, key: bytes) -> str:
    """The ID for a saved scan. A question has another one than the same finding when it is sure,
    so that `scan --changed` shows it as new when that happens."""
    return digest(key, "question", code) if finding.label is Label.MANUAL_CHECK else code


def visible(repo: Repo, result: ScanResult, state: State | None) -> View:
    """Without the dismissed findings."""
    everything = {f.name: getattr(result, f.name) for f in fields(ScanResult)}
    if not result.findings:  # nothing to hide, so damaged data doesn't matter either
        return View(**everything)
    if state is None:
        return View(**everything | {"warnings": [*result.warnings, local_state.WARNING]})
    codes = fingerprints(repo, result.findings, state.key)
    ids = short_ids([*codes, *state.records])
    kept = [
        Tagged(**asdict(f), id=ids.get(code, ""))
        for f, code in zip(result.findings, codes, strict=True)
        if not is_hidden(f, code, state)
    ]
    return View(**everything | {"findings": kept}, dismissed=len(result.findings) - len(kept))


def only_new(repo: Repo, result: ScanResult, state: State | None, earlier: SavedScan | None):
    """Also without what the earlier scan found. A finding without an ID counts as new."""
    shown = visible(repo, result, state)
    if state is None or earlier is None:
        return replace(shown, changed=True)
    found = zip(result.findings, fingerprints(repo, result.findings, state.key), strict=True)
    kept = [code for f, code in found if not is_hidden(f, code, state)]
    # The plain ID too: a finding that was sure is not new as a question.
    new = [
        f
        for f, code in zip(shown.findings, kept, strict=True)
        if not {code, _in_scan(f, code, state.key)} & earlier.codes
    ]
    older = len(shown.findings) - len(new)
    return replace(shown, findings=new, changed=True, since=earlier.when, older=older)


def _saved_scans(repo: Repo, state: State | None) -> list[SavedScan]:
    """If they are damaged, everything is shown, as without them."""
    try:
        return local_state.load_scans(state, repo.root) if state else []
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return []


def _unchecked(result: ScanResult, state: State) -> frozenset[str]:
    return frozenset(digest(state.key, "not checked", warning) for warning in result.warnings)


def read_scan(repo: Repo, result: ScanResult, state: State | None) -> SavedScan | None:
    """The newest scan to compare with. It must have checked everything that this one checked:
    otherwise an old problem that it missed would look new."""
    scans = _saved_scans(repo, state)
    return next((scan for scan in scans if scan.unchecked <= _unchecked(result, state)), None)


def remember(repo: Repo, result: ScanResult, state: State | None, when: int) -> bool:
    """Save which findings there are now. It only replaces a scan with the same unchecked parts,
    so an incomplete scan never takes the place of a complete one."""
    if state is None:
        return False
    found = zip(result.findings, fingerprints(repo, result.findings, state.key), strict=True)
    codes = frozenset(_in_scan(f, code, state.key) for f, code in found if code)
    scan = SavedScan(when, codes, _unchecked(result, state))
    others = [old for old in _saved_scans(repo, state) if old.unchecked != scan.unchecked]
    # Never drop the most complete one, however many others there are.
    best = min(others, key=lambda old: len(old.unchecked), default=None)
    others = [old for i, old in enumerate(others) if i < local_state.MAX_SCANS - 2 or old is best]
    try:
        local_state.save_scans(state, repo.root, [scan, *others])
    except (OSError, ValueError):
        return False
    return True


def comparison(result: ScanResult) -> Iterator[str]:
    """What `scan --changed` says about the older problems. Nothing for other commands."""
    if not isinstance(result, View) or not result.changed:
        return
    if result.since is None:
        yield "No earlier scan to compare with, so this shows every problem."
        return
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(result.since))
    yield f"Compared with the scan of {when}. New also means: in code that has changed."
    yield f"{result.older} older problem(s) still there. See them with: breaksec scan"
    if result.warnings:
        yield "Parts of the app are not checked, so a new problem there would not show up here."


def read_state(repo: Repo) -> State | None:
    try:
        return local_state.load(repo.root)
    except (OSError, ValueError, RecursionError):
        return None


def count(result: ScanResult) -> int:
    return result.dismissed if isinstance(result, View) else 0
