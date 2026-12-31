"""`scan` names the same unchecked parts of an app as `doors`.

This check finds nothing by itself. It only says what BREAK knows it can't judge, so that a
scan with no findings doesn't end with exit code 0 there. The list itself is in doors/.
"""

from __future__ import annotations

from breaksec.doors import javascript, tables
from breaksec.models import Finding, Repo


def check(repo: Repo) -> list[Finding]:
    return []


def not_checked(repo: Repo) -> list[str]:
    # Of the database, only the certain case: Supabase is used and no SQL file creates a table.
    database = [note for note in tables.not_checked(repo) if "this app uses Supabase" in note]
    return javascript.other_gaps(repo) + database
