"""Threat 13: env files that are in Git, or that the next `git add` would put there.

Repo checks may not run programs, so this file re-implements the part of Git's ignore
rules we need. tests/rules/secrets/test_t13.py compares it with the real Git.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from fnmatch import translate
from functools import cache

from breaksec.models import Finding, Label, Repo

TRACKED = "breaksec.t13.env-file-tracked"
NOT_IGNORED = "breaksec.t13.env-not-ignored"
TOO_BIG = "breaksec.t13.gitignore-too-big"

# Names like .env.example and example.env are meant to be committed.
TEMPLATE_WORDS = {"example", "sample", "template", "dist", "defaults", "schema"}

# Settings that are never secret, whatever their value is.
HARMLESS = {"NODE_ENV", "PORT", "HOST", "HOSTNAME", "TZ", "CI", "LOG_LEVEL"}
HARMLESS |= {"NEXT_TELEMETRY_DISABLED"}

# Far above any real project. Without limits, a hostile repo could keep us busy for hours.
MAX_PATTERNS = 5_000
MAX_PATTERN_CHARS = 100_000
MAX_COMPARISONS = 200_000

_ASSIGNMENT = re.compile(r"\s*(?:export\s+)?([\w.-]+)\s*=(.*)")
# dotenvx's public key can only encrypt. Next.js sends NEXT_PUBLIC_ values to every
# visitor, so they are not secret, unless the name says that somebody made a real
# secret public by mistake.
_PUBLIC_NAME = re.compile(
    r"DOTENV_PUBLIC_KEY|(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC)_(?!.*(?:SECRET|SERVICE|PRIVATE|PASSWORD))"
)


def _has_env_name(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()  # Windows opens .ENV as .env
    return name.startswith((".env.", ".env-")) or name.endswith(".env")


def is_template(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if name == ".env.vault":  # encrypted, so it can be committed
        return True
    last_word = re.split("[.-]", name.removesuffix(".env"))[-1]
    return _has_env_name(path) and last_word.lower() in TEMPLATE_WORDS


def is_env_file(path: str) -> bool:
    return _has_env_name(path) and not is_template(path)


def holds_secret(text: str) -> bool:
    """True if any variable has a value, unless it is harmless, public or encrypted."""
    for line in text.removeprefix("\ufeff").splitlines():
        match = _ASSIGNMENT.match(line)
        if not match or match[1] in HARMLESS or _PUBLIC_NAME.match(match[1]):
            continue
        value = match[2].strip()
        if value in ("", '""', "''") or value.startswith("#"):
            continue
        # dotenvx encrypts values so that the file can be committed.
        if not value.lstrip("\"'").startswith("encrypted:"):
            return True
    return False


def too_big(files: Mapping[str, str]) -> bool:
    """Would comparing the env files with every .gitignore line take too long?"""
    count = chars = pieces = 0
    for path, text in files.items():
        if path.rsplit("/", 1)[-1] == ".gitignore":
            lines = [x for x in text.split("\n") if x.strip() and not x.startswith("#")]
            count += len(lines)
            chars += sum(map(len, lines))
            pieces += sum(1 + line.count("/") for line in lines)  # compared one by one
    # A path is compared once for the file and once for every folder above it.
    path_parts = sum(len(path.split("/")) for path in files if _has_env_name(path))
    # Even without any pattern, every folder of every env file is looked up.
    lookups = sum(len(path.split("/")) ** 2 for path in files if _has_env_name(path))
    return (
        lookups > MAX_COMPARISONS
        or count > MAX_PATTERNS
        or chars > MAX_PATTERN_CHARS
        or pieces * path_parts > MAX_COMPARISONS
    )


def is_ignored(files: Mapping[str, str], path: str) -> bool:
    """Would Git ignore this path, going by the repo's .gitignore files?"""
    parts = path.split("/")
    # Check the parent folders too: Git never looks inside an ignored folder,
    # so nothing in there can be un-ignored.
    return any(
        _last_match_ignores(files, parts[:end], is_folder=end < len(parts))
        for end in range(1, len(parts) + 1)
    )


def _last_match_ignores(files: Mapping[str, str], parts: list[str], is_folder: bool) -> bool:
    ignored = False
    # From the root down, because the last matching line wins, and a .gitignore
    # in a subfolder counts as later than the ones above it.
    for depth in range(len(parts)):
        text = files.get("/".join([*parts[:depth], ".gitignore"]), "")
        for pattern, negated, folders_only in _patterns(text):
            if (is_folder or not folders_only) and _matches(pattern, parts[depth:]):
                ignored = not negated
    return ignored


@cache  # the same .gitignore is needed for every folder and every env file
def _patterns(text: str) -> list[tuple[str, bool, bool]]:
    """Each line as (pattern, starts with "!", ends with "/")."""
    found = []
    for line in text.removeprefix("\ufeff").split("\n"):
        line = _strip_end(line)
        if line and not line.startswith("#"):
            pattern = line.removeprefix("!")
            found.append((pattern.removesuffix("/"), line != pattern, pattern.endswith("/")))
    return found


def _strip_end(line: str) -> str:
    """Git drops spaces at the end of a line, except one written as backslash-space."""
    line = line.removesuffix("\r")
    stripped = line.rstrip(" ")
    return stripped + " " if stripped != line and stripped.endswith("\\") else stripped


def _matches(pattern: str, parts: list[str]) -> bool:
    # A pattern with a slash is relative to its .gitignore. Without one it matches at any depth.
    pattern = pattern.removeprefix("/") if "/" in pattern else "**/" + pattern
    wanted = pattern.split("/")
    # `reached` holds how many path parts the pattern can have used up so far. We track
    # all options at once, because backtracking could be made very slow on purpose.
    reached = {0}
    for i, glob in enumerate(wanted):
        if glob == "**":
            # Any number of folders, but at the end of a pattern at least one name.
            first = min(reached) + (i == len(wanted) - 1)
            reached = set(range(first, len(parts) + 1))
        else:
            name = _compile(glob)
            reached = {n + 1 for n in reached if n < len(parts) and name.match(parts[n])}
        if not reached:
            return False
    return len(parts) in reached


@cache  # a .gitignore with very many patterns is slow if we compile them for every folder
def _compile(glob: str) -> re.Pattern[str]:
    # Python's fnmatch has no backslash escapes, and writes [^a] as [!a].
    glob = re.sub(r"\\(.)", lambda m: f"[{m[1]}]" if m[1] in "*?[" else m[1], glob)
    return re.compile(translate(glob.replace("[^", "[!")))


def _finding(rule_id: str, path: str, message: str, guidance: str, label: Label) -> Finding:
    # Line 1, because the problem is the file as a whole and not one line in it.
    cwe, owasp = "CWE-540", "A01:2025 Broken Access Control"
    return Finding(rule_id, path, 1, message, guidance, label, cwe, owasp)


def check(repo: Repo) -> list[Finding]:
    findings = []
    # `tracked` is None when we could not ask Git. Then we don't guess.
    for path in sorted(filter(is_env_file, repo.tracked or ())):
        # A tracked file we could not read is reported too, since it may hold secrets.
        if path not in repo.files or holds_secret(repo.files[path]):
            findings.append(
                _finding(
                    TRACKED,
                    path,
                    "This env file is tracked by Git, so everyone who can read the repo can "
                    "read any secret in it.",
                    "Run `git rm --cached <this file>` and commit: this keeps your local copy. "
                    "Then rotate every key in the file (make a new one and revoke the old one), "
                    "because the old values stay in Git history.",
                    Label.DETECT_ONLY,
                )
            )
    # Only files that exist and hold secrets. "No .env line" alone would be noise.
    secret_files = [
        p for p in sorted(filter(is_env_file, repo.files)) if holds_secret(repo.files[p])
    ]
    if secret_files and too_big(repo.files):
        # Say that we skipped this, so that nobody takes silence for a clean result.
        findings.append(
            _finding(
                TOO_BIG,
                secret_files[0],
                "NOT CHECKED: the repo has too many .gitignore lines or env files for BREAK to "
                "tell whether Git ignores its env files.",
                "Run `git status --ignored` and check that every env file with secrets is "
                "listed as ignored.",
                Label.MANUAL_CHECK,
            )
        )
        return findings
    for path in secret_files:
        if not is_ignored(repo.files, path):
            findings.append(
                _finding(
                    NOT_IGNORED,
                    path,
                    "This env file holds secrets and no .gitignore covers it, so `git add .` "
                    "would put it in Git.",
                    "Ignore env files in .gitignore. A .gitignore does not affect files that "
                    "Git already tracks: those also need `git rm --cached <this file>`.",
                    Label.AUTO_FIX,
                )
            )
    return findings
