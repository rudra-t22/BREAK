"""Doors of the database, for apps in which the browser talks to Supabase or Firebase directly.

There, no page or address protects the data. Only the rules in the database do.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from breaksec.app_code import test_files
from breaksec.checks.auth._policies import databases
from breaksec.checks.secrets import t14_firebase, t14_public_database
from breaksec.doors._door import Door
from breaksec.doors._firebase import firebase_doors
from breaksec.doors._supabase import supabase_doors
from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES, PYTHON_SUFFIXES, is_test_code

_PYTHON_CLIENT = re.compile(r"^[ \t]{0,20}(?:from|import)[ \t]{1,5}supabase\b", re.MULTILINE)
# supabase.from("boats"), but not supabase.storage.from("photos") or Array.from("abc")
_FROM = re.compile(
    r"(?<!\bstorage)(?<!\bArray)(?<!\bBuffer)\s{0,40}\.(?:from|table)\(\s{0,20}['\"](\w{1,80})['\"]"
)


def _app(repo: Repo) -> Repo:
    """The repo without its tests."""
    tests = test_files(repo) | {p for p in repo.files if is_test_code(p) and p.endswith(".sql")}
    return replace(repo, files={p: t for p, t in repo.files.items() if p not in tests})


def _uses_supabase(repo: Repo) -> bool:
    return t14_public_database.uses_supabase(repo) or any(
        path.endswith(".py") and "supabase" in text and _PYTHON_CLIENT.search(text)
        for path, text in repo.files.items()
    )


def check(repo: Repo) -> list[Door]:
    repo = _app(repo)
    doors = supabase_doors(repo) if _uses_supabase(repo) else []
    return doors + firebase_doors(repo)


def not_checked(repo: Repo) -> list[str]:
    repo = _app(repo)
    return [*_supabase_gaps(repo), *_firebase_gaps(repo)]


def _supabase_gaps(repo: Repo) -> Iterator[str]:
    if not _uses_supabase(repo):
        return
    unread = {t14_public_database.NOT_CHECKED, t14_public_database.UNCLEAR}
    if any(finding.rule_id in unread for finding in t14_public_database.check(repo)):
        yield "NOT CHECKED: BREAK could not read all SQL files. Some tables may be missing here"
    known = {
        name
        for rules in databases(repo)
        for tables in rules.db.schemas.values()
        for name, table in tables.items()
        if table.created or table.has_rls or table.policies
    }
    if not known:
        yield (
            "NOT CHECKED: this app uses Supabase, but the SQL files with its tables and rules are "
            "not here. Look at the policies in the Supabase dashboard"
        )
        return
    used = set()
    for path, text in repo.files.items():
        if path.endswith((*CODE_SUFFIXES, *PYTHON_SUFFIXES)) and "supabase" in text.lower():
            used.update(match[1] for match in _FROM.finditer(text))
    views = re.compile(r"(?i)\bview\s{1,20}(?:if\s+not\s+exists\s+)?(?:public\.)?\"?(\w{1,80})")
    for path, text in repo.files.items():
        if path.endswith(".sql"):
            known.update(match[1] for match in views.finditer(text))
    if missing := used - known:
        yield (
            f"NOT CHECKED: the code uses {len(missing)} Supabase table(s) that the SQL files don't "
            "create. Look at their policies in the Supabase dashboard"
        )


def _firebase_gaps(repo: Repo) -> Iterator[str]:
    found = {finding.rule_id for finding in t14_firebase.check(repo)}
    if t14_firebase.NOT_CHECKED in found:
        yield "NOT CHECKED: a Firebase rules file is too large or too tangled for BREAK to read"
    if t14_firebase.NO_RULES in found:
        yield (
            "NOT CHECKED: this app uses a Firebase database or file storage, but its rules are not "
            "here. Look at the Rules tab in the Firebase console"
        )
