"""Which Python files can BREAK not read? This runs with the other checks, where a hostile file can
only use up their time, not BREAK's."""

from __future__ import annotations

from breaksec.checks.python._tree import parse
from breaksec.models import Finding, Repo


def check(repo: Repo) -> list[Finding]:
    return []


def not_checked(repo: Repo) -> list[str]:
    return [
        f"not fully analysed (this Python can't read it): {path}"
        for path, text in repo.files.items()
        if path.lower().endswith(".py") and parse(text) is None
    ]
