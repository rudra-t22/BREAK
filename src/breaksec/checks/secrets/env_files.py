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

# Last part of names that are meant to be committed. A .env.vault is encrypted.
TEMPLATE_ENDINGS = {"example", "sample", "template", "dist", "defaults", "schema", "vault"}

_ASSIGNMENT = re.compile(r"\s*(?:export\s+)?([\w.-]+)\s*=(.*)")
# Next.js sends NEXT_PUBLIC_ values to every visitor, so they are not secret,
# unless the name says that somebody made a real secret public by mistake.
_PUBLIC_NAME = re.compile(r"NEXT_PUBLIC_(?!.*(?:SECRET|SERVICE|PRIVATE|PASSWORD))")


def is_template(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith(".env.") and name.rsplit(".", 1)[-1].lower() in TEMPLATE_ENDINGS


def is_env_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return (name == ".env" or name.startswith(".env.")) and not is_template(path)


def holds_secret(text: str) -> bool:
    """True if any variable that is not public by design has a value."""
    for line in text.removeprefix("\ufeff").splitlines():
        match = _ASSIGNMENT.match(line)
        if match and not _PUBLIC_NAME.match(match[1]):
            value = match[2].strip()
            if value not in ("", '""', "''") and not value.startswith("#"):
                return True
    return False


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
        for line in text.removeprefix("\ufeff").split("\n"):
            pattern = _strip_end(line)
            if pattern.startswith("#"):
                continue
            negated = pattern.startswith("!")
            pattern = pattern.removeprefix("!")
            if pattern.endswith("/") and not is_folder:
                continue
            if _matches(pattern.removesuffix("/"), parts[depth:]):
                ignored = not negated
    return ignored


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
                    "read the secrets in it.",
                    "Run `git rm --cached <this file>` and commit: this keeps your local copy. "
                    "Then rotate every key in the file (make a new one and revoke the old one), "
                    "because the old values stay in Git history.",
                    Label.DETECT_ONLY,
                )
            )
    for path in sorted(filter(is_env_file, repo.files)):
        # Only files that exist and hold secrets. "No .env line" alone would be noise.
        if holds_secret(repo.files[path]) and not is_ignored(repo.files, path):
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
