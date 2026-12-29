"""Replay a repo's SQL files in memory and remember only what matters for threat 14.

Nothing is executed. For each table we keep: is row-level security (RLS) on, which
policies exist, and may visitors use the table at all. Later statements change what
earlier ones did, just like in the real database.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import NamedTuple

from breaksec.checks.secrets._sql import Token, Unclosed, statements

ENABLE = "enable row level security"
DISABLE = "disable row level security"
VISITORS = {"anon", "authenticated"}  # the two roles behind Supabase's public key

# Undo steps that some tools keep in the same file, below a comment such as this one.
SUPABASE_FOLDER = "supabase/migrations/"
_UNDO_STEPS = re.compile(
    r"^--[ \t]*(?:migrate:down|\+(?:goose|migrate) down|down(?: migration)?[ \t\r]*$)",
    re.IGNORECASE | re.MULTILINE,
)
# In `execute format('alter table %I ...', name)`, %I is where the name goes.
_SLOT = re.compile(r"%(?:\d+\$)?[IsL]")
_SCHEMA_SLOT = re.compile(r"%(?:\d+\$)?[Is]\.(?=%)")
_CHANGE = re.compile(r"\s*(?:alter|create|drop|grant|revoke)\b", re.IGNORECASE)
MAX_LOOP_CHARS = 500_000  # for all loops together, because each repeats its text


class Place(NamedTuple):
    path: str
    line: int


class Name(NamedTuple):
    schema: str
    table: str


@dataclass
class Policy:
    place: Place
    clauses: dict[str, list[str]]  # "for", "to", "using"... -> the words that follow


@dataclass
class Table:
    created: Place | None = None  # None if we only saw it being changed
    has_rls: bool = False
    rls_file: str = ""  # the last file that switched RLS on
    disabled: Place | None = None
    loop: Place | None = None  # code that may have switched RLS on for this table
    blocked: set[str] = field(default_factory=set)  # visitor roles without any access
    policies: dict[str, Policy] = field(default_factory=dict)
    columns: set[str] = field(default_factory=set)


def is_migration(path: str) -> bool:
    """Migrations run once each, in the order of their names."""
    *folders, name = path.split("/")
    return "migrations" in folders or name[0].isdigit()


def _find(words: list[str], phrase: str) -> int:
    """The position of these words, or -1."""
    wanted = phrase.split()
    for i in range(len(words) - len(wanted) + 1):
        if words[i] == wanted[0] and words[i : i + len(wanted)] == wanted:
            return i
    return -1


def _without_undone(found: Iterable[list[Token] | Unclosed]) -> list[list[Token] | Unclosed]:
    """Leave out what stands between `begin` and `rollback`: the database forgets it."""
    kept: list[list[Token] | Unclosed] = []
    begin = None  # where the open transaction starts in `kept`
    for statement in found:
        words = [] if isinstance(statement, Unclosed) else [t.text for t in statement]
        if words[:1] == ["begin"] or words[:2] == ["start", "transaction"]:
            begin = len(kept)
        elif words[:1] in (["commit"], ["end"]):
            begin = None
        elif words[:1] == ["rollback"] and "to" not in words and begin is not None:
            kept[begin:] = [s for s in kept[begin:] if isinstance(s, Unclosed)]
            begin = None
        kept.append(statement)
    return kept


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


def _is_text(token: Token) -> bool:
    return token.text[0] in "$'"


def _new_columns(words: list[str]) -> set[str]:
    """The columns in `create table x (id uuid, role text)` or `alter table x add column role`."""
    found, depth = set(), 0
    for i, word in enumerate(words):
        depth += (word == "(") - (word == ")")
        if words[0] == "create" and depth == 1 and word in ("(", ","):
            found.update(words[i + 1 : i + 2])
        elif words[0] == "alter" and word == "add":
            found.update(words[_skip(words, i + 1, "column", "if not exists") :][:1])
    return {word.removeprefix('"') for word in found}


def _content(token: Token) -> str:
    """What is inside the quotes. In '...' a quote is written twice, in $$ it is not."""
    text = token.text[1:]
    return text.replace("''", "'") if token.text[0] == "'" else text


class Database:
    """What we know after the statements so far."""

    def __init__(self) -> None:
        self.schemas: dict[str, dict[str, Table]] = {}
        self.exposed = {"public"}  # schemas that visitors may use
        self.unclosed: list[Place] = []
        self.undo_steps: list[Place] = []  # not replayed, although Supabase would run them
        self.since_loop: list[Table] = []  # tables left open since the last such loop
        self.any_blocked: list[Table] = []
        self.loop_chars = 0
        self.has_rls_function = False  # Supabase's "automatic RLS": a function, and
        self.automatic_rls = False  # a trigger that runs it for every new table
        self.path = ""
        self.schema = "public"  # where a table goes if its name has no schema

    def run_file(self, path: str, text: str) -> None:
        self.path, self.schema = path, "public"
        if undo := _UNDO_STEPS.search(text):
            if SUPABASE_FOLDER in path:
                self.undo_steps.append(Place(path, text.count("\n", 0, undo.start()) + 1))
            text = text[: undo.start()]
        for statement in _without_undone(statements(text.removeprefix("\ufeff"))):
            if isinstance(statement, Unclosed):
                self.unclosed.append(Place(path, statement.line))
            elif statement[0].text == "do":
                self._run_do_block(statement)
            else:
                self._run(statement)

    # --- `do $$ ... $$` runs its body right away, unlike `create function` ---

    def _run_do_block(self, statement: list[Token]) -> None:
        body = next(filter(_is_text, statement), None)
        if body is None:
            return
        inside: list[list[Token]] = []
        for inner in statements(_content(body), body.line):
            if isinstance(inner, Unclosed):
                self.unclosed.append(Place(self.path, inner.line))
            else:
                inside.append(inner)
        tokens = [t for inner in inside for t in inner]
        words = {t.text for t in tokens}
        # A loop over a list written in the code: take the tables that the list names.
        # A loop that asks Postgres for its list could return any table.
        names: list[str] = []
        if not words & {"pg_tables", "pg_class", "tables"}:
            known = self.schemas.get("public", {})
            texts = {_content(t).removeprefix("public.") for t in tokens if _is_text(t)}
            names = sorted(text for text in texts if text in known)
        never = False  # inside `if false then ... end if`
        for inner in inside:
            start = [token.text for token in inner[:9]]
            never = never and not {"end", "else", "elsif"} & set(start[:1])
            never = never or _find(start, "if false then") >= 0
            if never:
                continue
            for i, token in enumerate(inner):
                # Skip what can stand before a statement here, such as `if ... then`.
                starts = i == 0 or inner[i - 1].text in ("begin", "then", "else", "loop")
                if starts and _CHANGE.fullmatch(token.text):
                    self._run(inner[i:])
                    break
            else:
                if "execute" in words:
                    self._run_built_sql(inner, names, Place(self.path, statement[0].line))

    def _run_built_sql(self, inner: list[Token], names: list[str], block: Place) -> None:
        """Run SQL that the code puts together as text, once for each table name."""
        texts = list(filter(_is_text, inner))
        while texts and not _CHANGE.match(_content(texts[0])):
            texts.pop(0)
        if not texts:
            return
        # Either format('alter table %I ...', name) or 'alter table ' || name || ' ...'
        uses_format = any(t.text == "format" for t in inner)
        sql = _content(texts[0]) if uses_format else "%I".join(map(_content, texts))
        sql = _SCHEMA_SLOT.sub("public.", sql)
        self.loop_chars += len(names) * len(sql)
        if not _SLOT.search(sql):
            names = [""]  # it is about one fixed table
        elif not names or self.loop_chars > MAX_LOOP_CHARS:
            # We don't know the tables. A made-up one still shows what the loop does.
            names = ["every_table"]
            if ENABLE in " ".join(sql.lower().split()):
                for table in self.since_loop:
                    table.loop, table.disabled = block, None
                self.since_loop = []
        for name in names:
            name = name if re.fullmatch(r"[a-z_][a-z0-9_]*", name) else f'"{name}"'
            for made in statements(_SLOT.sub(lambda _, n=name: n, sql), texts[0].line):
                if isinstance(made, Unclosed):
                    self.unclosed.append(Place(self.path, made.line))
                else:
                    self._run(made)

    # --- Single statements ---

    def _run(self, statement: list[Token]) -> None:
        words = [t.text for t in statement]
        here = Place(self.path, statement[0].line)
        match words:
            case ["create", "table", *_] | ["create", "unlogged", "table", *_]:
                pos = _skip(words, words.index("table") + 1, "if not exists")
                # Postgres has no `engine`. ClickHouse and MySQL do.
                if _find(words, ") engine =") < 0:
                    name = self._name(words, pos)[0]
                    self._create_table(name, here)
                    self._table(name).columns |= _new_columns(words)
            case ["select", *_] if "into" in words:  # makes a new table from a query
                pos = _skip(words, words.index("into") + 1, "unlogged", "table")
                if words[pos : pos + 1] not in (["temp"], ["temporary"]):
                    self._create_table(self._name(words, pos)[0], here)
            case ["alter", "table", *_]:
                self._alter_table(statement, words)
            case ["drop", "table", *_]:
                for name in self._names(words, _skip(words, 2, "if exists")):
                    self._drop_table(name)
            case ["drop", "schema", *_] if is_migration(self.path):
                for name in self._names(words, _skip(words, 2, "if exists")):
                    self.schemas.pop(name.table, None)
            case ["create" | "alter" | "drop", "policy", *_]:
                self._change_policy(words, here)
            case ["grant" | "revoke", *_]:
                self._change_access(words)
            case ["reset", "search_path" | "all"]:
                self.schema = "public"
            case ["set", *_]:
                self._set_search_path(words)
            case ["create", "event", "trigger", *_]:
                if self.has_rls_function and "ddl_command_end" in words:
                    self.automatic_rls = True
            case ["drop", "event", "trigger", *_]:
                self.automatic_rls = False
            case ["create", *_] if "event_trigger" in words:
                if any(ENABLE in w.lower() for w in words if w[0] in "$'"):
                    self.has_rls_function = True

    def _name(self, words: list[str], pos: int) -> tuple[Name, int]:
        """Read `table` or `schema.table`. Also returns the position after it."""
        parts = [self.schema, words[pos] if pos < len(words) else ""]
        pos += 1
        while words[pos : pos + 1] == ["."]:
            parts += words[pos + 1 : pos + 2]
            pos += 2
        schema, name = (part.removeprefix('"') for part in parts[-2:])
        return Name(schema, name), pos

    def _names(self, words: list[str], pos: int) -> list[Name]:
        """Read `table, schema.table, ...`."""
        name, pos = self._name(words, pos)
        names = [name]
        while words[pos : pos + 1] == [","]:
            name, pos = self._name(words, pos + 1)
            names.append(name)
        return names

    def _table(self, name: Name) -> Table:
        return self.schemas.setdefault(name.schema, {}).setdefault(name.table, Table())

    def _create_table(self, name: Name, here: Place) -> None:
        table = self._table(name)
        if table.created and is_migration(here.path) and not is_migration(table.created.path):
            # The migrations make this table themselves, so a file such as schema.sql
            # was only a copy, and maybe an old one. Forget what it said.
            table = self.schemas[name.schema][name.table] = Table()
        if not table.created:
            if is_migration(here.path):
                table.blocked.clear()  # a loose file took access away, but did anyone run it?
            table.created = here
            table.has_rls |= self.automatic_rls
            self.since_loop.append(table)

    def _alter_table(self, statement: list[Token], words: list[str]) -> None:
        name, pos = self._name(words, _skip(words, 2, "if exists", "only"))
        if words[pos : pos + 1] == ["add"]:
            self._table(name).columns |= _new_columns(words)
        if words[pos : pos + 2] == ["rename", "to"]:
            self._move(name, Name(name.schema, self._name(words, pos + 2)[0].table))
        elif words[pos : pos + 2] == ["set", "schema"]:
            self._move(name, Name(self._name(words, pos + 2)[0].table, name.table))
        elif _find(words, ENABLE) > _find(words, DISABLE):
            self._enable(self._table(name))
        elif (at := _find(words, DISABLE)) >= 0:
            table = self._table(name)
            table.has_rls, table.loop = False, None
            table.disabled = Place(self.path, statement[at].line)
            self.since_loop.append(table)

    def _enable(self, table: Table) -> None:
        table.has_rls, table.rls_file = True, self.path
        off = table.disabled
        if off and is_migration(self.path) and not is_migration(off.path):
            # A loose script such as debug.sql may have been run after this migration, so
            # keep reporting it. If it also created the table, it must have come first.
            if not table.created or table.created.path != off.path:
                return
        table.disabled = None

    def _move(self, old: Name, new: Name) -> None:
        if old.table in self.schemas.get(old.schema, {}):
            table = self.schemas[old.schema].pop(old.table)
            self.schemas.setdefault(new.schema, {})[new.table] = table

    def _drop_table(self, name: Name) -> None:
        table = self.schemas.get(name.schema, {}).get(name.table)
        # Nobody knows if a script such as reset.sql was run. Outside the migrations,
        # a drop only counts for a table that the same file created.
        same_file = table and table.created and table.created.path == self.path
        if table and (same_file or is_migration(self.path)):
            del self.schemas[name.schema][name.table]

    def _change_policy(self, words: list[str], here: Place) -> None:
        pos = _skip(words, 2, "if exists")
        if words[pos + 1 : pos + 2] != ["on"]:
            return
        policy = words[pos].removeprefix('"')
        name, end = self._name(words, pos + 2)
        policies = self._table(name).policies
        if words[0] == "create":
            policies[policy] = Policy(here, _clauses(words[end:]))
        elif words[0] == "drop":
            policies.pop(policy, None)
        elif policy in policies:
            if words[end : end + 2] == ["rename", "to"]:
                policies[words[-1].removeprefix('"')] = policies.pop(policy)
            else:
                policies[policy].clauses |= _clauses(words[end:])

    def _change_access(self, words: list[str]) -> None:
        """`revoke all on notes from anon` and `grant ... on ... to anon`."""
        grant = words[0] == "grant"
        on, end = _find(words, "on"), _find(words, "to" if grant else "from")
        roles = {w.removeprefix('"') for w in words[end + 1 :]} & (VISITORS | {"public"})
        if on < 0 or end < on or not roles:
            return
        if "public" in roles:  # here this means the role that everybody has
            roles = VISITORS if grant else roles
        target = words[on + 1 : end]
        if target[:1] == ["schema"]:
            if grant:
                self.exposed |= {n.table for n in self._names(target, 1)}
        elif target[:2] == ["all", "tables"]:
            if grant:
                for table in self.any_blocked:
                    table.blocked.clear()
                self.any_blocked = []
        else:
            for name in self._names(target, _skip(target, 0, "table")):
                table = self._table(name)
                if grant:
                    table.blocked -= roles
                elif words[1] == "all":
                    table.blocked |= roles
                    self.any_blocked.append(table)

    def _set_search_path(self, words: list[str]) -> None:
        """`set search_path = app, public`: from now on, new tables go into app."""
        pos = _skip(words, 1, "local", "session")
        names = [w.strip("\"'") for w in words[pos + 2 :] if w not in (",", '"$user')]
        if words[pos : pos + 1] == ["search_path"] and names:
            self.schema = "public" if names[0] in ("", "default") else names[0]
