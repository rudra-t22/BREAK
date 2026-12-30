"""Threat 8 in Supabase's SQL files: the database itself lets people choose their role.

1. A trigger for new accounts copies the role from the sign-up data. Anyone can call Supabase's
   signUp with any data, also if the app's own form has no field for a role.
2. A policy lets people update their own row, and that row holds their role.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from breaksec.checks.auth._policies import _COPIES_ROLE, _TESTS_ROLE, Rules, Who
from breaksec.checks.secrets._sql import Unclosed, statements
from breaksec.checks.secrets._t14_replay import Place

USERS = re.compile(r"(?i)(?:user|profile|account|member|membership|employee|staff|admin|role)s?$")
_ROLE_COLUMN = re.compile(r"(?:(?:user|account|member)_?)?role|is_?(?:super_?)?(?:admin|staff)")
# With only these, choosing is part of the app: a buyer or a seller, a student or a teacher.
_POWER = re.compile(
    r"(?i)'(?:\w{0,20}_)?(?:admin\w{0,10}|super\w{0,10}|staff|moderator|root|owner)'"
)
_MAYBE_POWER = re.compile(
    r"(?i)'(?:instructor|manager|operator|agent|editor|organi[sz]er|librarian|support|coach)'"
)
# Something looks at the role: role = 'admin', user.role === "admin", is_admin
_USES_ROLE = re.compile(
    r"(?i)\brole\"?\s?(?:::\s?\w{1,30}\s?)?(?:=|!==?|===?|<>|\bin\b)\s?[(\[]?\s?[\"']"
    r"|\bis_?(?:admin|staff)\b"
)


def copied_role(files: list[tuple[str, str]], rules: Rules) -> Iterator[tuple[Place, bool]]:
    """(where the role is copied, is it certain) for each trigger of a new account."""
    makes_accounts = {function for table, function in rules.triggers if table == "users"}
    everything = "\n".join(text for _, text in files)
    certain = bool(_POWER.search(everything))
    if not makes_accounts or not (certain or _MAYBE_POWER.search(everything)):
        return
    for path, text in files:
        for statement in statements(text) if _COPIES_ROLE.search(text.lower()) else ():
            if isinstance(statement, Unclosed) or statement[0].text != "create":
                continue
            names = {token.text.removeprefix('"') for token in statement[:9]}
            for token in statement if names & makes_accounts else ():
                body = token.text.lower()
                copy = _COPIES_ROLE.search(body)
                if copy and not _TESTS_ROLE.search(body):
                    line = token.line + body.count("\n", 0, copy.start())
                    yield Place(path, line), certain


def own_role(files: list[tuple[str, str]], rules: Rules, code: Iterator[str]) -> Iterator[Place]:
    """The policies with which people can update their own role."""
    risky = [
        name
        for name, table in sorted(rules.db.schemas.get("public", {}).items())
        if USERS.search(name)
        and any(map(_ROLE_COLUMN.fullmatch, table.columns))
        and rules.who(name, "update") in (Who.OWNER, Who.OPEN)
        and not rules.protects_role(name)
    ]
    # A role that nothing looks at gives nobody any rights.
    if risky and any(map(_USES_ROLE.search, (*(text for _, text in files), *code))):
        for name in risky:
            place = rules.own_update(name)
            if place:
                yield place
