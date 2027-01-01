"""The data that BREAK's modules pass to each other."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path


class Label(StrEnum):
    AUTO_FIX = "auto-fix"
    DETECT_ONLY = "detect-only"
    MANUAL_CHECK = "manual-check"


@dataclass(frozen=True)
class Repo:
    """A repo held in memory. Detectors and fixers only see this, never the disk."""

    root: Path
    files: Mapping[str, str]  # path relative to root, with "/" separators -> file text
    tracked: frozenset[str] | None = None  # paths Git tracks; None if we could not ask Git
    warnings: tuple[str, ...] = ()  # anything we did not read, and why
    languages: Mapping[str, int] = field(default_factory=dict)  # other than JavaScript -> files
    language_apps: frozenset[str] = frozenset()  # those that have their own app, not just scripts
    skipped: tuple[str, ...] = ()  # folders with code that look like a tool's own cache or output

    def with_file(self, path: str, text: str) -> Repo:
        """A copy of this repo with one file changed. The disk is not touched."""
        return replace(self, files={**self.files, path: text})


@dataclass(frozen=True)
class Finding:
    rule_id: str  # breaksec.tNN.<slug>
    path: str
    line: int
    message: str  # what is wrong; must never contain a secret's value
    guidance: str  # what a person should do about it
    label: Label
    cwe: str
    owasp: str
    # Position in the file's text, so text[start:end] is the matched code.
    # Both are 0 for repo checks, which are about a file rather than some code.
    start: int = 0
    end: int = 0
    # For a finding about a door: what the door does. The code of the door doesn't always show it.
    does: str = ""


@dataclass(frozen=True)
class Fix:
    """A proposed new version of one file. It may differ from the finding's file."""

    path: str
    new_text: str
    summary: str


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]  # everything, in the order it is shown
    warnings: list[str] = field(default_factory=list)
    unparsed: frozenset[str] = frozenset()  # files Semgrep could not fully parse
    code_findings: tuple[Finding, ...] = ()  # the part that came from Semgrep
    test_files: int = 0  # searched for secret keys only, because visitors never run them
    skipped: tuple[str, ...] = ()  # see Repo
    code_warnings: tuple[str, ...] = ()  # the warnings that came from Semgrep
