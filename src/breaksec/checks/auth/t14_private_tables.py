"""Threat 14: a policy that lets everyone read a table with private data.

`for select using (true)` is right for products, and wrong for bookings with phone numbers. The
names of the table and its columns are only a hint, so this asks the owner to check.
"""

from __future__ import annotations

import re

from breaksec.checks.auth._browser_pages import open_tables
from breaksec.checks.auth._policies import rules_for
from breaksec.checks.secrets._t14_replay import VISITORS, Policy, Table
from breaksec.checks.secrets.t14_public_database import (
    _FILES_ONLY,
    _TIGHTEN,
    _passes,
    _projects,
    uses_supabase,
)
from breaksec.models import Finding, Label, Repo

# How to reach a person, or worse
_PRIVATE_COLUMN = re.compile(
    r"(?:\w+_)?(?:e?_?mail|phone|mobile|street_address|birth_?(?:day|date)|date_of_birth|dob|ssn|iban"
    r"|passport|salary|diagnosis|home_address|shipping_address)(?:_address|_number)?"
)
# A business shows its phone number on purpose.
_BUSINESS = re.compile(
    r"shop|store|restaurant|venue|compan|business|organi[sz]ation|location|branch|office|vendor"
    r"|partner|sponsor|school|clinic|hotel|listing|event|agenc|setting|job|provider|supplier"
)
# Things that one person has with the app, if a column says whose they are
_OF_ONE_PERSON = re.compile(
    r"order|invoice|payment|booking|reservation|message|chat|conversation|ticket|cart|purchase"
    r"|medical|prescription|appointment|document|transaction|journal|diar"
)
_WHOSE = re.compile(r"(?:user|owner|customer|client|patient|member|sender|recipient|profile)_?id")


def _read_problems(name: str, table: Table) -> list[tuple[Policy, str]]:
    """Each policy that lets too many people read this table, and what is wrong with it."""
    policies = table.policies.values()
    if any("restrictive" in policy.clauses.get("as", []) for policy in policies):
        return []
    found = ((policy, _read_problem(name, table, policy)) for policy in policies)
    return [(policy, problem) for policy, problem in found if problem]


def _read_problem(name: str, table: Table, policy: Policy) -> str:
    """What is wrong with this policy. Empty if it looks fine."""
    clauses = policy.clauses
    roles = {w.removeprefix('"') for w in clauses.get("to", ["public"])}
    passes = _passes(clauses.get("using", []))
    if (clauses.get("for") or ["all"])[0] != "select" or not passes:
        return ""
    personal = any(map(_PRIVATE_COLUMN.fullmatch, table.columns)) and not _BUSINESS.search(name)
    owned = _OF_ONE_PERSON.search(name) and any(map(_WHOSE.fullmatch, table.columns))
    if not (roles & (VISITORS | {"public"}) and (personal or owned)):
        return ""
    everyone = passes == "everyone" and roles & {"public", "anon"}
    who = "anyone on the internet" if everyone else "every signed-in user"
    what = "contact details or other private data" if personal else "what belongs to one person"
    return (
        f"This policy lets {who} read every row, and the names in this table look like {what}. "
        "Check whether everyone may see all of it."
    )


def private_and_open(name: str, table: Table) -> bool:
    """Is this table reported here? Then threat 2 says nothing about reading its rows."""
    return table.has_rls and bool(_read_problems(name, table))


def check(repo: Repo) -> list[Finding]:
    findings: dict[tuple[str, int], Finding] = {}
    reported = None
    for root in _projects(repo.files) if uses_supabase(repo) else ():
        for name, table in rules_for(repo, root).db.schemas.get("public", {}).items():
            if not private_and_open(name, table):
                continue
            if reported is None:
                reported = open_tables(repo)
            if name in reported:  # threat 1 already says so, at the admin page
                continue
            for policy, message in _read_problems(name, table):
                place = policy.place
                findings[place] = Finding(
                    "breaksec.t14.private-data-readable",
                    place.path,
                    place.line,
                    message,
                    _TIGHTEN.format("using") + _FILES_ONLY,
                    Label.MANUAL_CHECK,
                    "CWE-862: Missing Authorization",
                    "A01:2025 Broken Access Control",
                )
    return list(findings.values())
