"""What do the repo's SQL files let visitors do? Used for apps that run in the browser.

There the page can't protect anything, only the database can. Threat 14's replay tells us
which row-level security (RLS) policies exist in the end. This file asks who they let in.
"""

from __future__ import annotations

import re
from enum import IntEnum
from functools import lru_cache

from breaksec.checks.secrets._per_repo import once_per_repo
from breaksec.checks.secrets._sql import Unclosed, statements
from breaksec.checks.secrets._t14_replay import VISITORS, Database, Place, Policy
from breaksec.checks.secrets.t14_public_database import (
    _NOT_REPLAYED,
    MAX_SQL_CHARS,
    _cut,
    _lets_write,
    _passes,
    _projects,
    _unbracket,
)
from breaksec.models import Repo


class Who(IntEnum):
    """Who gets in. If a table has several policies, the most open one counts."""

    ADMIN = 0  # only admins, or nobody
    RULE = 1  # some other rule about the row
    OWNER = 2  # everyone, for their own rows
    OPEN = 3  # everyone who has an account, or simply everyone
    UNKNOWN = 4  # the SQL files don't say


# People can change their own user_metadata, so a policy must not believe it.
_USER_METADATA = re.compile(r"user_metadata|raw_user_meta_data")
_ADMIN = re.compile(
    r"admin|has_role|has_permission|authorize|is_staff|moderator|service_role|\brole\b"
)
_ASKS_WHO = re.compile(r"auth\s?\.\s?(?:uid|jwt|role)|admin|has_role|has_permission")
_COPIES_ROLE = re.compile(
    r"(?:user_metadata|raw_user_meta_data)\W{1,20}(?:user_?)?(?:role|is_admin)"
)
_TESTS_ROLE = re.compile(r"'admin'|\bin\s?\(")
# case when ... then 'seller' else 'buyer' end
_ROLE_ANSWER = re.compile(r"\b(?:then|else)\s+(\S)")
_AFTER_ROLE = r"'?[\s)]{0,5}(?:::\s?\w{1,40}[\s)]{0,5})?"
# ... ->> 'role' = 'seller', case ... ->> 'role' when 'seller'
_COMPARES_ROLE = re.compile(rf"{_COPIES_ROLE.pattern}{_AFTER_ROLE}(?:=|when)\s?'")
# wanted text := new.raw_user_meta_data ->> 'role'
_KEEPS_ROLE = re.compile(
    rf"\b(\w{{1,60}})(?:\s\w{{1,60}})?\s?:?=[^;=]{{0,60}}?{_COPIES_ROLE.pattern}"
)
_IN_LIST = r"\s?(?:not\s)?in\s?\(\s?'"
_ADMIN_TEXT = re.compile(r"'\w{0,30}(?:admin|super|staff|owner|moderator|root)\w{0,30}'")
_ROLE_COLUMN = re.compile(r"\b(?:\w{1,30}_)?(?:role|admin)\b")
_GUARDS_ROLE = re.compile(r"\b(?:new|old)\s?\.\s?(?:\w{1,30}_)?(?:role|admin)\b")

MAX_WORDS = 2000  # in one condition; only matters in hostile files


def _judge(words: list[str]) -> Who:
    """Who gets through a condition such as `auth.uid() = user_id or is_admin()`?"""
    if len(words) > MAX_WORDS:
        return Who.UNKNOWN
    return max(map(_judge_part, _cut(_unbracket(words), "or")))


def _judge_part(words: list[str]) -> Who:
    text = " ".join(words).lower()
    if _passes(words) or _USER_METADATA.search(text):
        return Who.OPEN
    if "'authenticated" in text and "uid" not in text:
        return Who.OPEN
    if _ADMIN.search(text):
        return Who.ADMIN
    return Who.OWNER if "auth . uid" in text and "from" not in words else Who.RULE


def _applies(policy: Policy, command: str) -> bool:
    roles = {w.removeprefix('"') for w in policy.clauses.get("to", ["public"])}
    commands = (policy.clauses.get("for") or ["all"])[0]
    return commands in ("all", command) and bool(roles & (VISITORS | {"public"}))


def _condition(policy: Policy, command: str) -> list[str]:
    """`with check` judges new rows, `using` picks the existing ones."""
    check = policy.clauses.get("with", [])[1:]
    return check if command == "insert" and check else policy.clauses.get("using", [])


class Rules:
    """The answers for one database."""

    def __init__(self, files: tuple[tuple[str, str], ...]) -> None:
        self.files = files
        self.db = Database()
        self.functions: dict[str, str] = {}  # name -> its text
        self.triggers: list[tuple[str, str]] = []  # (table, function)
        self.closed: set[str] = set()  # functions visitors may not call
        self.fixed_columns: set[str] = set()  # tables whose role column can't be updated
        self._known: dict[tuple[str, str], Who] = {}
        for path, text in files:
            self.db.run_file(path, text)
            for statement in statements(text):
                if not isinstance(statement, Unclosed):
                    self._read([token.text.removeprefix('"') for token in statement])

    def _read(self, words: list[str]) -> None:
        """Remember functions, triggers and grants, which threat 14 doesn't need."""
        start = words[:5]
        if words[0] == "create" and "function" in start:
            self.functions[_name(words, words.index("function") + 1)] = " ".join(words).lower()
        elif words[0] == "create" and "trigger" in start and "on" in words:
            called = {"function", "procedure"} & set(words)
            if called and ("before" in words or "users" in words):
                table = _name(words, words.index("on") + 1)
                self.triggers.append((table, _name(words, words.index(called.pop()) + 1)))
        elif words[0] in ("grant", "revoke") and "on" in words:
            on = words.index("on")
            what, rest = words[1:on], words[on + 1 :]
            name = _name(rest, 1 if rest[:1] in (["table"], ["function"]) else 0)
            if "authenticated" not in rest:
                return
            if rest[0] == "function":
                (self.closed.add if words[0] == "revoke" else self.closed.discard)(name)
            elif {"update", "all"} & set(what):
                # `revoke update (role)` does nothing while the whole table may be updated.
                if words[0] == "revoke" and "(" not in what:
                    self.fixed_columns.add(name)
                elif words[0] == "grant" and (
                    "(" not in what or _ROLE_COLUMN.search(" ".join(what))
                ):
                    self.fixed_columns.discard(name)

    def who(self, table: str, command: str) -> Who:
        """Who may select, insert, update, upsert or delete rows of this table?"""
        if (table, command) not in self._known:
            self._known[table, command] = self._who(table, command)
        return self._known[table, command]

    def _who(self, table: str, command: str) -> Who:
        if command == "upsert":
            return max(self.who(table, "insert"), self.who(table, "update"))
        found = self.db.schemas.get("public", {}).get(table)
        if not found or found.loop or not (found.created or found.has_rls):
            return Who.UNKNOWN
        if found.blocked >= VISITORS:
            return Who.ADMIN
        if not found.has_rls:
            return Who.OPEN
        allowed, limits = [Who.ADMIN], [Who.OPEN]  # without any policy, nobody gets in
        for policy in found.policies.values():
            if _applies(policy, command):
                words = _condition(policy, command)
                if "restrictive" in policy.clauses.get("as", []):
                    limits.append(_judge(words))
                elif command != "select" and _lets_write(words, command):
                    allowed.append(Who.OPEN)  # for reading, a public branch is normal
                else:
                    allowed.append(_judge(words))
        return min(max(allowed), *limits)

    def who_calls(self, function: str) -> Who:
        """Who can get something out of supabase.rpc("function")?"""
        text = self.functions.get(function)
        if text is None:
            return Who.UNKNOWN
        # Without `security definer` it has only the rights of the person who calls it.
        harmless = function in self.closed or "security definer" not in text
        return Who.RULE if harmless or _ASKS_WHO.search(text.replace(function, " ")) else Who.OPEN

    def protects_role(self, table: str) -> bool:
        """Does a trigger, a column grant or a `with check` stop people changing their role?"""
        if table in self.fixed_columns:
            return True
        if any(
            on == table and _GUARDS_ROLE.search(self.functions.get(function, ""))
            for on, function in self.triggers
        ):
            return True
        found = self.db.schemas.get("public", {}).get(table)
        updates = [p for p in found.policies.values() if _applies(p, "update")] if found else []
        checks = [" ".join(p.clauses.get("with", [])) for p in updates]
        return bool(checks) and all(map(_ROLE_COLUMN.search, checks))

    def everyone_reads(self, table: str) -> bool:
        """Does a policy say so: `for select using (true)`? Without RLS, nobody decided that."""
        found = self.db.schemas.get("public", {}).get(table)
        return bool(found and found.has_rls) and any(
            _applies(policy, "select") and _passes(_condition(policy, "select")) == "everyone"
            for policy in found.policies.values()
        )

    def own_update(self, table: str) -> Place | None:
        """The policy that lets people change their own row."""
        found = self.db.schemas.get("public", {}).get(table)
        for policy in found.policies.values() if found else ():
            if _applies(policy, "update") and _judge(_condition(policy, "update")) is Who.OWNER:
                return policy.place
        return None

    def sign_up_role(self) -> str:
        """What the database does with a role from the sign-up form: copied, tested, ignored."""
        texts = [text for text in self.functions.values() if _COPIES_ROLE.search(text)]
        if texts:
            return "tested" if all(map(_TESTS_ROLE.search, texts)) else "copied"
        return "ignored" if any(table == "users" for table, _ in self.triggers) else "unknown"

    def picks_fixed_role(self) -> bool:
        """Does every function that reads a role from the sign-up form seem to choose one of a few
        fixed texts? That proves nothing, but a person should look before they worry."""
        texts = [text for text in self.functions.values() if _COPIES_ROLE.search(text)]
        return bool(texts) and all(map(_picks_fixed_role, texts))


def _picks_fixed_role(text: str) -> bool:
    """The same for one function. If one of the texts is 'admin', the choice is no help."""
    names = set(_KEEPS_ROLE.findall(text))
    if _ADMIN_TEXT.search(text) or len(names) > 20:  # so many only in a hostile file
        return False
    role = "|".join([_COPIES_ROLE.pattern + _AFTER_ROLE, *(rf"\b{name}" for name in sorted(names))])
    if re.search(rf"(?:{role}){_IN_LIST}", text):
        return True
    # Or the role is only compared, and never saved itself.
    compared, read = (len(p.findall(text)) for p in (_COMPARES_ROLE, _COPIES_ROLE))
    return compared == read and set(_ROLE_ANSWER.findall(text)) == {"'"}


def _name(words: list[str], position: int) -> str:
    """`users` for auth.users, "auth"."users" and users."""
    if words[position + 1 : position + 2] == ["."]:
        position += 2
    return words[position] if position < len(words) else ""


@lru_cache(maxsize=100)  # a repo with many apps has many databases
def _rules(files: tuple[tuple[str, str], ...]) -> Rules:
    return Rules(files)


@once_per_repo
def _grouped(repo: Repo) -> dict[str, list[str]]:
    return _projects(repo.files)


@once_per_repo
def rules_for(repo: Repo, app: str) -> Rules:
    """The database of the app in this folder. A repo can have several."""
    projects = _grouped(repo)
    roots = [root for root in projects if app.startswith(root)]
    if len(projects) == 1:
        roots = list(projects)
    paths = projects[max(roots, key=len)] if roots else []
    files = tuple((p, repo.files[p]) for p in paths if not _NOT_REPLAYED.search(p))
    too_much = sum(len(text) for _, text in files) > MAX_SQL_CHARS
    return _rules(() if too_much else files)


def databases(repo: Repo) -> list[Rules]:
    """All databases in the repo. Too much SQL gives none: threat 14 then says so."""
    projects = [
        tuple((path, repo.files[path]) for path in paths if not _NOT_REPLAYED.search(path))
        for paths in _projects(repo.files).values()
    ]
    if sum(len(text) for files in projects for _, text in files) > MAX_SQL_CHARS:
        return []
    return [_rules(files) for files in projects]
