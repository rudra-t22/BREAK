"""Recognise a finding again: to hide the dismissed ones, and for `scan --changed` the older ones.

No source text and no line numbers are saved."""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import asdict, dataclass, replace

from breaksec import local_state
from breaksec.local_state import SavedScan, State, digest
from breaksec.models import Finding, Repo, ScanResult

WHOLE_FILE = {"breaksec.t14.firebase-rules-not-checked", "breaksec.t14.sql-not-checked"}


def _block(lines: list[str], number: int) -> str:
    """The line plus everything indented under it: a function's first line and its body."""
    first = lines[number - 1]
    indent = len(first) - len(first.lstrip())
    end = number
    while end < len(lines):
        line = lines[end]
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
        for i in indices:
            f = findings[i]
            if f.rule_id.startswith("breaksec.t13.") or f.rule_id in WHOLE_FILE:
                code = text
            elif 0 <= f.start < f.end <= len(text):
                code = text[f.start : f.end]
            elif f.start == f.end == 0 and 1 <= f.line <= len(lines):
                if f.line not in line_ids:
                    code = _block(lines, f.line)
                    line_ids[f.line] = digest(key, "line", code) if code else ""
                code = line_ids[f.line]
                if not code:
                    continue
            else:
                continue
            groups[digest(key, "finding", f.rule_id, path, code)].append(i)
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


def visible(repo: Repo, result: ScanResult, state: State | None) -> View:
    """Without the dismissed findings."""
    warnings = result.warnings
    if not result.findings:  # nothing to hide, so damaged data doesn't matter either
        return View([], warnings, result.unparsed, result.code_findings, result.test_files)
    if state is None:
        warnings = [*warnings, local_state.WARNING]
        kept = result.findings
    else:
        codes = fingerprints(repo, result.findings, state.key)
        ids = short_ids([*codes, *state.records])
        kept = [
            Tagged(**asdict(f), id=ids.get(code, ""))
            for f, code in zip(result.findings, codes, strict=True)
            if code not in state.records
        ]
    return View(
        kept,
        warnings,
        result.unparsed,
        result.code_findings,
        result.test_files,
        len(result.findings) - len(kept),
    )


def only_new(repo: Repo, result: ScanResult, state: State | None, earlier: SavedScan | None):
    """Also without what the earlier scan found. A finding without an ID counts as new."""
    shown = visible(repo, result, state)
    if state is None or earlier is None:
        return replace(shown, changed=True)
    codes = fingerprints(repo, result.findings, state.key)
    kept = [code for code in codes if code not in state.records]
    new = [f for f, code in zip(shown.findings, kept, strict=True) if code not in earlier.codes]
    older = len(shown.findings) - len(new)
    return replace(shown, findings=new, changed=True, since=earlier.when, older=older)


def read_scan(repo: Repo, state: State | None) -> SavedScan | None:
    """The scan to compare with. If it is damaged, everything is shown, as without one."""
    try:
        return local_state.load_scan(state, repo.root) if state else None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def remember(repo: Repo, result: ScanResult, state: State | None, when: int) -> bool:
    """Save which findings there are now. Not after an incomplete scan: what that one missed
    would look new the next time."""
    if state is None or result.warnings:
        return False
    codes = frozenset(fingerprints(repo, result.findings, state.key)) - {""}
    try:
        local_state.save_scan(state, repo.root, SavedScan(when, codes))
    except (OSError, ValueError):
        return False
    return True


def comparison(result: ScanResult) -> Iterator[str]:
    """What `scan --changed` says about the older problems. Nothing for other commands."""
    if not isinstance(result, View) or not result.changed:
        return
    if result.since is None:
        yield "No earlier complete scan to compare with, so this shows every problem."
        return
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(result.since))
    yield f"Compared with the scan of {when}. New also means: in code that has changed."
    yield f"{result.older} older problem(s) still there. See them with: breaksec scan"


def read_state(repo: Repo) -> State | None:
    try:
        return local_state.load(repo.root)
    except (OSError, ValueError, RecursionError):
        return None


def count(result: ScanResult) -> int:
    return result.dismissed if isinstance(result, View) else 0
