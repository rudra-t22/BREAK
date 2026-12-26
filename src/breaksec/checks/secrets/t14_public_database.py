"""Threat 14: a Supabase database that anyone on the internet can query.

A browser talks to Supabase directly, with a key that every visitor can see. The only
thing between a visitor and a table is row-level security (RLS): rules inside Postgres
that decide, for each row, who may read or change it.

We "replay" the repo's SQL files in the order Supabase runs them, remember only what
matters for RLS, and report what is still open at the end. No SQL is ever executed.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import NamedTuple

from breaksec.models import Finding, Label, Repo

NO_RLS = "breaksec.t14.table-without-rls"
DISABLED = "breaksec.t14.rls-disabled"
OPEN_POLICY = "breaksec.t14.public-write-policy"
UNCLEAR = "breaksec.t14.rls-set-in-a-loop"
NOT_CHECKED = "breaksec.t14.sql-not-checked"

# Far above any real project. Reading this much takes a few seconds.
MAX_SQL_CHARS = 5_000_000

# --- Part 1: cut SQL text into statements -------------------------------------------


class Token(NamedTuple):
    """One word or symbol. The first character of the text says what it is:

    "  a quoted name    '  a string    $  a $$ body $$    anything else: as written.
    Unquoted words are in lower case, because Postgres reads USERS and users as one name.
    """

    text: str
    line: int


class Unclosed(NamedTuple):
    """A quote or comment that never ends, so the rest of the file is unreadable."""

    line: int


_NEXT = re.compile(
    r"""(?P<skip>\s+|--[^\n]*|\\[^\n]*)   # space, a comment, a command for the psql program
      | (?P<comment>/\*)
      | (?P<quote>[eE]?'|")
      | (?P<dollar>\$(?:[^\W\d]\w*)?\$)   # $$ or $name$
      | (?P<word>\w[\w$]*)
      | (?P<symbol>.)""",
    re.VERBOSE | re.DOTALL,
)
# Everything up to the closing quote. A doubled quote ('it''s') does not close it.
# The + after * means "never go back", so a hostile file cannot make this slow.
_QUOTED = {
    "'": re.compile(r"((?:[^']|'')*+)'"),
    "e'": re.compile(r"((?:[^'\\]|\\.|'')*+)'", re.DOTALL),  # E'it\'s'
    '"': re.compile(r'((?:[^"]|"")*+)"'),
}
_COMMENT_EDGE = re.compile(r"/\*|\*/")


def _comment_end(text: str, pos: int) -> int:
    """Where the comment ends, or -1. Postgres allows a comment inside a comment."""
    depth = 0
    for edge in _COMMENT_EDGE.finditer(text, pos):
        depth += 1 if edge[0] == "/*" else -1
        if depth == 0:
            return edge.end()
    return -1


def statements(text: str, line: int = 1) -> Iterator[list[Token] | Unclosed]:
    """Split SQL into statements. `line` is the line number that the text starts on."""
    pos = 0
    current: list[Token] = []
    while pos < len(text):
        match = _NEXT.match(text, pos)
        assert match  # noqa: S101 - the last option in _NEXT matches any character
        kind, found, end = match.lastgroup, match[0], match.end()
        token = None
        if kind == "comment":
            end = _comment_end(text, pos)
        elif kind == "quote":
            quoted = _QUOTED[found.lower()].match(text, end)
            end = quoted.end() if quoted else -1
            token = found[-1] + quoted[1] if quoted else None
        elif kind == "dollar":
            close = text.find(found, end)
            token = "$" + text[end:close]
            end = close + len(found) if close >= 0 else -1
        elif kind != "skip":
            token = found.lower()
        if end < 0:
            yield Unclosed(line)
            return
        if token == ";":  # noqa: S105 - not a password
            if current:
                yield current
            # A database dump can have rows of data here, which are not SQL.
            if current and current[0].text == "copy" and current[-1].text == "stdin":
                data_end = text.find("\n\\.", end)
                end = data_end if data_end >= 0 else len(text)
            current = []
        elif token is not None:
            current.append(Token(token, line))
        line += text.count("\n", pos, end)
        pos = end
    if current:
        yield current


# --- Part 2: replay the statements ---------------------------------------------------


class Place(NamedTuple):
    path: str
    line: int


Name = tuple[str, str]  # schema, table


@dataclass
class Policy:
    place: Place
    clauses: dict[str, list[str]]  # "for", "to", "using"... -> the words that follow


@dataclass
class Table:
    created: Place | None = None  # None if we only saw it being changed
    has_rls: bool = False
    disabled: Place | None = None
    loop: Place | None = None  # code that may have switched RLS on for this table
    policies: dict[str, Policy] = field(default_factory=dict)


def _find(words: list[str], phrase: str) -> int:
    """The position of these words, or -1."""
    wanted = phrase.split()
    for i in range(len(words) - len(wanted) + 1):
        if words[i] == wanted[0] and words[i : i + len(wanted)] == wanted:
            return i
    return -1


def _skip(words: list[str], pos: int, *phrases: str) -> int:
    """Step over optional words such as `if exists`."""
    for phrase in phrases:
        wanted = phrase.split()
        if words[pos : pos + len(wanted)] == wanted:
            pos += len(wanted)
    return pos


def _clauses(words: list[str]) -> dict[str, list[str]]:
    """Split the end of a policy into its parts, ignoring keywords inside brackets."""
    clauses: dict[str, list[str]] = {}
    part: list[str] = []
    depth = 0
    for word in words:
        if depth == 0 and word in ("as", "for", "to", "using", "with"):
            part = clauses[word] = []
        else:
            depth += (word == "(") - (word == ")")
            part.append(word)
    return clauses


class Database:
    """What we know about the tables after the statements so far."""

    def __init__(self) -> None:
        self.tables: dict[Name, Table] = {}
        self.since_loop: list[Table] = []  # tables left open since the last such loop
        self.unclosed: list[Place] = []
        self.path = ""
        self.schema = "public"  # where a table goes if its name has no schema

    def run_file(self, path: str, text: str) -> None:
        self.path, self.schema = path, "public"
        # dbmate and goose keep the undo steps in the same file, below such a comment.
        text = re.split(r"(?im)^--[ \t]*(?:migrate:down|\+goose down)", text)[0]
        for statement in statements(text.removeprefix("\ufeff")):
            if isinstance(statement, Unclosed):
                self.unclosed.append(Place(path, statement.line))
            elif statement[0].text == "do":
                self._run_do_block(statement)
            else:
                self._run(statement)

    def _run_do_block(self, statement: list[Token]) -> None:
        """`do $$ ... $$` runs its body right away, unlike `create function`."""
        body = next((t for t in statement if t.text[0] in "$'"), None)
        if body is None:
            return
        words: list[str] = []
        for inner in statements(body.text[1:], body.line):
            if isinstance(inner, Unclosed):
                self.unclosed.append(Place(self.path, inner.line))
                break
            words += [t.text for t in inner]
            for i, token in enumerate(inner):
                # Skip what can stand before a statement here, such as `if ... then`.
                starts = i == 0 or inner[i - 1].text in ("begin", "then", "else", "loop")
                if starts and token.text in ("create", "alter", "drop"):
                    self._run(inner[i:])
                    break
        self._run_dynamic_sql(words, Place(self.path, statement[0].line))

    def _run_dynamic_sql(self, words: list[str], place: Place) -> None:
        """Handle a loop that builds `alter table ... enable row level security` as text."""
        strings = [w[1:] for w in words if w[0] in "$'"]
        if "execute" not in words or not any(
            "enable row level security" in " ".join(s.lower().split()) for s in strings
        ):
            return
        # If the loop asks Postgres for its list of tables, we can't know which it gets.
        unknown = any(w.strip('"') in ("pg_tables", "pg_class", "tables") for w in words)
        names = {s.removeprefix("public.") for s in strings}
        if unknown:
            for table in self.since_loop:
                table.loop, table.disabled = place, None
            self.since_loop = []
            return
        for name in names:
            if table := self.tables.get(("public", name)):
                table.has_rls, table.disabled = True, None

    def _name(self, words: list[str], pos: int) -> tuple[Name, int]:
        """Read `table` or `schema.table`. Also returns the position after it."""
        parts = [self.schema, words[pos] if pos < len(words) else ""]
        pos += 1
        while words[pos : pos + 1] == ["."]:
            parts += words[pos + 1 : pos + 2]
            pos += 2
        schema, name = (part.removeprefix('"') for part in parts[-2:])
        return (schema, name), pos

    def _table(self, name: Name) -> Table:
        return self.tables.setdefault(name, Table())

    def _run(self, statement: list[Token]) -> None:
        words = [t.text for t in statement]
        if words[0] == "create":
            pos = _skip(words, 1, "unlogged")  # temporary and foreign tables don't match
            if words[pos : pos + 1] == ["table"]:
                self._create_table(words, pos + 1, statement[0].line)
        if words[:2] == ["alter", "table"]:
            self._alter_table(statement, words)
        elif words[:2] == ["drop", "table"]:
            self._drop_tables(words)
        elif words[1:2] == ["policy"]:
            self._change_policy(words, statement[0].line)
        elif words[0] == "set":
            pos = _skip(words, 1, "local", "session")
            # set search_path = app, public: new tables now go into app
            names = [w.strip("\"'") for w in words[pos + 2 :] if w not in (",", '"$user')]
            if words[pos : pos + 1] == ["search_path"] and names:
                self.schema = names[0] or "public"

    def _create_table(self, words: list[str], pos: int, line: int) -> None:
        name, _ = self._name(words, _skip(words, pos, "if not exists"))
        table = self._table(name)
        # A second `create table` for the same name is a copy, for example in schema.sql.
        if not table.created:
            table.created = Place(self.path, line)
            self.since_loop.append(table)

    def _alter_table(self, statement: list[Token], words: list[str]) -> None:
        name, pos = self._name(words, _skip(words, 2, "if exists", "only"))
        if words[pos : pos + 2] == ["rename", "to"]:
            self._move(name, (name[0], self._name(words, pos + 2)[0][1]))
        elif words[pos : pos + 2] == ["set", "schema"]:
            self._move(name, (self._name(words, pos + 2)[0][1], name[1]))
        elif _find(words, "enable row level security") >= 0:
            table = self._table(name)
            table.has_rls, table.disabled = True, None
        elif (at := _find(words, "disable row level security")) >= 0:
            table = self._table(name)
            table.has_rls, table.loop = False, None
            table.disabled = Place(self.path, statement[at].line)
            self.since_loop.append(table)

    def _move(self, old: Name, new: Name) -> None:
        if old in self.tables:
            self.tables[new] = self.tables.pop(old)

    def _drop_tables(self, words: list[str]) -> None:
        pos = _skip(words, 2, "if exists")
        while pos < len(words):
            name, pos = self._name(words, pos)
            table = self.tables.get(name)
            # Nobody knows if a script such as reset.sql was run. Outside the migrations,
            # a drop only counts for a table that the same file created.
            same_file = table and table.created and table.created.path == self.path
            if same_file or is_migration(self.path):
                self.tables.pop(name, None)
            if words[pos : pos + 1] != [","]:
                break
            pos += 1

    def _change_policy(self, words: list[str], line: int) -> None:
        pos = _skip(words, 2, "if exists")
        if words[pos + 1 : pos + 2] != ["on"]:
            return
        policy = words[pos].removeprefix('"')
        name, end = self._name(words, pos + 2)
        policies = self._table(name).policies
        if words[0] == "create":
            policies[policy] = Policy(Place(self.path, line), _clauses(words[end:]))
        elif words[0] == "drop":
            policies.pop(policy, None)
        elif words[0] == "alter" and policy in policies:
            if words[end : end + 2] == ["rename", "to"]:
                policies[words[-1].removeprefix('"')] = policies.pop(policy)
            else:
                policies[policy].clauses |= _clauses(words[end:])


# --- Part 3: which files, in which order ---------------------------------------------


def is_migration(path: str) -> bool:
    """Migrations run once each, in the order of their names."""
    *folders, name = path.split("/")
    return "migrations" in folders or name[0].isdigit()


def uses_supabase(repo: Repo) -> bool:
    """Plain Postgres behind a server doesn't need RLS, so there we stay quiet."""
    return any(
        "supabase" in path.split("/")[:-1]
        or (path.rsplit("/", 1)[-1] == "package.json" and '"@supabase/' in text)
        for path, text in repo.files.items()
    )


def _projects(paths: Iterable[str]) -> dict[str, list[str]]:
    """Group files by the folder that holds `supabase/`: a repo can have several apps."""
    paths = [
        p
        for p in paths
        if p.lower().endswith(".sql")
        # Undo steps, and tests, which clean up after themselves.
        and not p.endswith(("/down.sql", ".down.sql"))
        and "supabase/tests/" not in p
    ]
    roots = {p[: ("/" + p).index("/supabase/")] for p in paths if "/supabase/" in "/" + p}
    projects: dict[str, list[str]] = {}
    # Migrations come first, because they are what Supabase really runs.
    for path in sorted(paths, key=lambda p: (not is_migration(p), p)):
        folders = path.split("/")[:-1]
        above = ("".join(f + "/" for f in folders[:n]) for n in range(len(folders), 0, -1))
        root = next((folder for folder in above if folder in roots), "")
        projects.setdefault(root, []).append(path)
    return projects


# --- Part 4: what to report ----------------------------------------------------------

_ENABLE = (
    "Row-level security (RLS) makes Postgres check, for every row, who may read or change "
    "it. Switch it on and say who may do what, for example: "
    "`alter table notes enable row level security; create policy own_rows on notes "
    "for all to authenticated using ((select auth.uid()) = user_id);`. "
    "RLS without any policy blocks every visitor, so add the policies in the same "
    "migration and test the app. "
)
_FILES_ONLY = (
    "BREAK only sees the SQL files, not the real database: check the tables and policies "
    "in the Supabase dashboard too."
)
_TIGHTEN = (
    "Replace `true` with a rule about the row, for example "
    "`using ((select auth.uid()) = user_id)`. If only your server needs this, delete the "
    "policy: the secret (service_role) key skips row-level security anyway. "
)


def _finding(
    rule_id: str, place: Place, message: str, guidance: str, label: Label = Label.DETECT_ONLY
) -> Finding:
    # Postgres knows who is asking (the public key means "anon") but never checks whether
    # they are allowed to. That is missing authorization, not missing authentication.
    # OWASP lists CWE-862 under A01.
    cwe, owasp = "CWE-862: Missing Authorization", "A01:2025 Broken Access Control"
    return Finding(rule_id, place.path, place.line, message, guidance, label, cwe, owasp)


def _always_true(words: list[str]) -> bool:
    return [w for w in words if w not in ("(", ")")] in (["true"], ["1", "=", "1"])


def _policy_problem(policy: Policy) -> str:
    """Who can do what because of this policy. Empty if it looks fine."""
    clauses = policy.clauses
    if "restrictive" in clauses.get("as", []):
        return ""  # this kind can only take access away
    command = (clauses.get("for") or ["all"])[0]
    roles = {w.removeprefix('"') for w in clauses.get("to", ["public"])}
    everyone = bool(roles & {"public", "anon"})
    # `using` picks the existing rows, `with check` judges the new ones.
    can_change = command in ("all", "update", "delete") and _always_true(clauses.get("using", []))
    can_add = command in ("all", "insert") and _always_true(clauses.get("with", [])[1:])
    what = {"update": "change", "delete": "delete"}.get(command, "change or delete")
    if can_change and everyone:
        return (
            f"This policy lets anyone on the internet {what} every row. The public key it "
            "needs is in every visitor's browser."
        )
    if can_change and "authenticated" in roles:
        return (
            f"This policy lets every signed-in user {what} every row, including other "
            "people's. Usually anyone can sign up."
        )
    if can_add and everyone:
        return (
            "This policy lets anyone on the internet add rows, with any content and as "
            "many as they like. That can be intended, for example for a contact form."
        )
    return ""


def _report(db: Database) -> Iterator[Finding]:
    loops = set()
    for (schema, _), table in db.tables.items():
        # Supabase's API serves the public schema, and files through storage.objects.
        if schema in ("public", "storage"):
            for policy in table.policies.values():
                if problem := _policy_problem(policy):
                    yield _finding(OPEN_POLICY, policy.place, problem, _TIGHTEN + _FILES_ONLY)
        if schema != "public" or table.has_rls:
            continue
        if table.disabled:
            yield _finding(
                DISABLED,
                table.disabled,
                "Row-level security is switched off for this table, so anyone with the "
                "public key, which is in every visitor's browser, can read and change it.",
                _ENABLE + _FILES_ONLY,
            )
        elif table.loop:
            loops.add(table.loop)
        elif table.created:
            yield _finding(
                NO_RLS,
                table.created,
                "This table never gets row-level security, so anyone with the public key, "
                "which is in every visitor's browser, can read and change it.",
                _ENABLE + _FILES_ONLY,
            )
    for place in loops:
        yield _finding(
            UNCLEAR,
            place,
            "This code switches on row-level security for a list of tables that only the "
            "real database knows, so BREAK can't tell whether every table is covered.",
            "Check in the Supabase dashboard that every table has RLS on. Writing one "
            "`alter table ... enable row level security` per table is easier to check.",
            Label.MANUAL_CHECK,
        )
    for place in db.unclosed:
        yield _finding(
            NOT_CHECKED,
            place,
            "NOT CHECKED: a quote or comment that starts here never ends, so BREAK could not "
            "read the rest of this SQL.",
            "Close the quote or comment and scan again.",
            Label.MANUAL_CHECK,
        )


def check(repo: Repo) -> list[Finding]:
    if not uses_supabase(repo):
        return []
    projects = _projects(repo.files)
    sql_files = [path for paths in projects.values() for path in paths]
    if sum(len(repo.files[path]) for path in sql_files) > MAX_SQL_CHARS:
        # Say that we skipped this, so that nobody takes silence for a clean result.
        return [
            _finding(
                NOT_CHECKED,
                Place(sql_files[0], 1),
                "NOT CHECKED: this repo has too much SQL for BREAK to read.",
                "Check in the Supabase dashboard that every table has row-level security.",
                Label.MANUAL_CHECK,
            )
        ]
    findings: list[Finding] = []
    for paths in projects.values():
        db = Database()
        for path in paths:
            db.run_file(path, repo.files[path])
        findings += _report(db)
    return findings
