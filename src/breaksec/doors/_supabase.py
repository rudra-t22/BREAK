"""Doors of a Supabase database: tables, views, storage buckets, and functions for browsers.

A browser talks to all of them directly, with the public key. Threat 14's replay tells us which
row-level security (RLS) policies exist in the end. Here we ask who each of them lets in.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from breaksec.checks.auth._policies import Rules, Who, databases
from breaksec.checks.secrets._sql import Token, Unclosed, statements
from breaksec.checks.secrets._t14_replay import (
    _UNDO_STEPS,
    VISITORS,
    Place,
    Policy,
    Table,
    _find,
    is_migration,
)
from breaksec.checks.secrets.t14_public_database import _BUILT_IN
from breaksec.doors._answer import USES, Answer, Use, make_door, table_doors
from breaksec.doors._door import Does, Door
from breaksec.doors._sql_rules import (
    MAX_WORDS,
    UID,
    WHO,
    Function,
    Judge,
    closing,
    default_roles,
    read_function,
    simplify,
    split,
    table_name,
    unwrap,
)
from breaksec.models import Repo

EVERYBODY = VISITORS | {"public"}  # in Postgres, `public` is the role that everyone has
# The role from the sign-up form, unless it is only compared: `->> 'role' = 'host'`
_COPIES_ROLE = re.compile(
    r"(?:user_metadata|raw_user_meta_data)[^\w]{1,20}(?:user_?)?(?:role|is_admin)\b"
    r"(?!['\s)]{0,9}(?:=\s{0,9}'|in\s{0,9}\())"
)
MAX_BUCKET_RULES = 100_000  # only matters in hostile files
MAX_WRITTEN_OUT = 500_000  # words in one function, with variables written out


@dataclass
class Callable:
    """A function in the public schema, which a browser can call."""

    function: Function
    callers: set[str]


@dataclass
class Bucket:
    place: Place
    public: bool = False
    created: bool = False  # False: only a policy names it


@dataclass
class View:
    place: Place
    query: list[str]
    invoker: bool  # uses the rights of the visitor, not those of the person who made it


@dataclass
class Extras:
    """What threat 14's replay doesn't keep."""

    functions: dict[str, Function] = field(default_factory=dict)
    callable: dict[str, dict[int, Callable]] = field(default_factory=dict)  # by name and count
    views: dict[str, View] = field(default_factory=dict)
    buckets: dict[str, Bucket] = field(default_factory=dict)
    callers: set[str] = field(default_factory=lambda: set(EVERYBODY))  # of a new function

    def read(self, path: str, tokens: list[Token]) -> None:
        words = [token.text for token in tokens]
        start = words[:5]
        if words[0] == "create" and "function" in start:
            self._create_function(path, tokens)
        elif words[0] == "create" and "view" in start:
            at = _after(words, "view", "if", "not", "exists")
            schema, name, end = _name(words, at)
            query = words.index("as", end) + 1 if "as" in words[end:] else end
            options = " ".join(words[end:query]).replace("'", "")
            invoker = bool(re.search(r"security_invoker(?! = (?:false|off|0))", options))
            if schema == "public":
                place = Place(path, tokens[0].line)
                self.views[name] = View(place, words[query:], invoker)
        elif words[0] == "drop" and "view" in start:
            self.views.pop(_name(words, _after(words, "view", "if", "exists"))[1], None)
        elif words[:2] == ["drop", "function"]:
            _, name, end = _name(words, _after(words, "function", "if", "exists"))
            for old in self._named(name, words[end:]):
                if is_migration(path) or old.function.path == path:
                    del self.callable[name][old.function.count]
        elif words[:2] == ["alter", "function"] and "definer" in words:
            for found in self._named(_name(words, 2)[1], []):
                found.function.words += ["security", "definer"]
        elif words[:3] == ["alter", "default", "privileges"] and "functions" in words:
            roles = EVERYBODY.intersection(words)
            if "schema" in words:
                roles -= {"public"}  # Postgres ignores that part
            if "revoke" in words:
                self.callers -= roles
            elif "grant" in words:
                self.callers |= roles
        elif words[0] in ("grant", "revoke"):
            self._change_callers(words)
        elif words[:5] == ["insert", "into", "storage", ".", "buckets"]:
            self._add_buckets(path, tokens)
        elif words[:4] == ["update", "storage", ".", "buckets"]:
            opened = "public = true" in " ".join(words)
            for word in words:
                if opened and word[0] == "'" and word[1:] in self.buckets:
                    self.buckets[word[1:]].public = True

    def _create_function(self, path: str, tokens: list[Token]) -> None:
        found = read_function(path, tokens)
        if not found or found[0] in _BUILT_IN:
            return
        schema, name, function = found
        self.functions[name] = function
        returns = function.words[1:2] if function.words[:1] == ["returns"] else []
        if schema == "public" and returns not in (["trigger"], ["event_trigger"]):
            same_name = self.callable.setdefault(name, {})
            old = same_name.get(function.count)
            callers = old.callers if old else set(self.callers)
            same_name[function.count] = Callable(function, callers)

    def _named(self, name: str, rest: list[str]) -> list[Callable]:
        """The functions that `name` or `name(uuid, int)` means."""
        count = None
        if rest[:1] == ["("]:
            inside = rest[1 : closing(rest, 0)]
            count = len(split(inside, ",")) if inside else 0
        same_name = self.callable.get(name, {})
        return [same_name[n] for n in list(same_name) if count in (None, n)]

    def _change_callers(self, words: list[str]) -> None:
        """`revoke execute on function add_coins(uuid, int) from public, anon`"""
        grant = words[0] == "grant"
        end = next((i for i, w in enumerate(words) if w == ("to" if grant else "from")), 0)
        roles = {w.strip('"') for w in words[end:]} & EVERYBODY
        if "on" not in words[:end] or not roles:
            return
        on = words.index("on") + 1
        if words[on : on + 2] == ["all", "functions"]:
            found = [
                called for same_name in self.callable.values() for called in same_name.values()
            ]
        elif words[on] in ("function", "routine"):
            found = []
            for part in split(words[on + 1 : end], ","):
                _, name, after = _name(part, 0)
                found += self._named(name, part[after:])
        else:
            return
        for called in found:
            called.callers = called.callers | roles if grant else called.callers - roles

    def _add_buckets(self, path: str, tokens: list[Token]) -> None:
        """`insert into storage.buckets (id, name, public) values ('photos', 'photos', true)`"""
        words = [token.text for token in tokens]
        end = closing(words, 5)
        columns = [w.strip('"') for w in words[6:end] if w != ","]
        rest = words[end + 1 :]
        public_later = "public = true" in " ".join(rest)
        rows = [rest[1:]]  # insert ... select 'photos', 'photos', true
        if rest[:1] == ["values"]:
            rows = [row[1 : closing(row, 0)] for row in split(rest[1:], ",", "on")]
        line = tokens[0].line
        for row in rows:
            values = dict(zip(columns, split(row, ","), strict=False))
            name = (values.get("id") or [""])[0]
            if name[:1] == "'":
                public = values.get("public", ["false"])[:1] != ["false"]
                self.buckets[name[1:]] = Bucket(Place(path, line), public or public_later, True)


def _after(words: list[str], word: str, *optional: str) -> int:
    position = words.index(word) + 1
    while words[position : position + 1] and words[position] in optional:
        position += 1
    return position


def _name(words: list[str], at: int) -> tuple[str, str, int]:
    """Schema and name of `boats` or `public.boats`, and the position after it."""
    schema = "public"
    if words[at + 1 : at + 2] == ["."]:
        schema, at = words[at].strip('"'), at + 2
    return schema, words[at].strip('"') if at < len(words) else "", at + 1


class Supabase:
    """The doors of one database."""

    def __init__(self, rules: Rules) -> None:
        self.db = rules.db
        self.rules = rules
        self.extras = Extras()
        kept = []
        for path, text in rules.files:
            undo = _UNDO_STEPS.search(text)
            for statement in statements(text[: undo.start()] if undo else text):
                if not isinstance(statement, Unclosed):
                    self.extras.read(path, statement)
                    kept.append(statement)
        self._tables: dict[tuple[str, str], Use | None] = {}
        self._bodies: dict[tuple[int, int], tuple[Answer, Answer, Does]] = {}
        self.copied_role = any(map(_COPIES_ROLE.search, rules.functions.values()))
        functions = self.extras.functions
        self.judge = Judge(functions, self._columns, self._role_is_safe, default_roles(kept))

    def _columns(self, table: str) -> set[str]:
        found = self.db.schemas.get("public", {}).get(table)
        return found.columns if found else set()

    def _role_is_safe(self, table: str) -> bool:
        """Is a role in this table given by the owner? Or can people give it to themselves?"""
        writes = max(
            (self.rules.who(table, command) for command in ("insert", "update")),
            key=lambda who: -1 if who is Who.UNKNOWN else who,
        )
        open_to_all = Who.OWNER <= writes <= Who.OPEN
        return not self.copied_role and (not open_to_all or self.rules.protects_role(table))

    def doors(self) -> Iterator[Door]:
        for schema in sorted(self.db.exposed - _BUILT_IN):
            for name, table in sorted(self.db.schemas.get(schema, {}).items()):
                uses = {command: self._table_use(name, table, command) for command in USES}
                known = {command: use for command, use in uses.items() if use}
                full_name = name if schema == "public" else f"{schema}.{name}"
                yield from table_doors(f"table {full_name}", known)
        for name, view in self.extras.views.items():
            use = Use(self._view_answer(name, view), *view.place)
            yield make_door(f"read view {name}", "table", Does.READS, use)
        yield from self._bucket_doors()
        for name, same_name in self.extras.callable.items():
            for called in same_name.values():
                function = called.function
                _, answer, does = self._body(function, 0)
                use = Use(min(answer, _cap(called.callers)), function.path, function.line)
                yield make_door(f"call function {name}", "action", does, use)

    # --- Tables ---

    def _table_use(self, name: str, table: Table, command: str) -> Use | None:
        policy_place = next((policy.place for policy in table.policies.values()), None)
        rls_place = Place(table.rls_file, 1) if table.rls_file else None
        place = table.created or policy_place or rls_place
        if not place:
            return None  # the SQL files hardly mention it
        if table.blocked >= VISITORS:
            return Use(Answer.CERTAIN, *place)
        cap = Answer.ACCOUNT if "anon" in table.blocked else Answer.EVERYONE
        if not table.has_rls:
            if table.loop:
                return Use(Answer.UNSURE, *place)
            if table.created or table.disabled:
                return Use(cap, *(table.disabled or place))
        use = self._policies(list(table.policies.values()), command, name, place)
        use = use._replace(answer=min(use.answer, cap))
        # Was RLS really switched on? Only a file that nobody has to run says so, or no file.
        maybe = table.created and is_migration(table.created.path)
        maybe = maybe and bool(table.rls_file) and not is_migration(table.rls_file)
        if maybe or not table.has_rls:
            use = use._replace(answer=max(use.answer, Answer.UNSURE))
        return use

    def _policies(
        self, policies: list[Policy], command: str, table: str, place: Place, bucket=None
    ) -> Use:
        """The widest policy counts. A restrictive one can only take away."""
        best = Use(Answer.CERTAIN, *place)  # without any policy, only the server gets in
        limits = []
        for policy in policies:
            roles = {w.strip('"') for w in policy.clauses.get("to", ["public"])} & EVERYBODY
            if (policy.clauses.get("for") or ["all"])[0] not in ("all", command) or not roles:
                continue
            answer = self._policy(policy, command, table, bucket)
            if "restrictive" in policy.clauses.get("as", []):
                limits.append((roles, answer))
            elif min(answer, _cap(roles)) > best.answer:
                best = Use(min(answer, _cap(roles)), *policy.place)
        for roles, answer in limits:
            about_all = "public" in roles or roles >= VISITORS
            if about_all or ("authenticated" in roles and best.answer < Answer.EVERYONE):
                best = best._replace(answer=min(best.answer, answer))
        return best

    def _policy(self, policy: Policy, command: str, table: str, bucket: str | None) -> Answer:
        using = policy.clauses.get("using", [])
        check = policy.clauses.get("with", [])[1:]
        if command == "insert":
            using, check = check or using, []
        if not using:
            return Answer.CERTAIN  # Postgres lets nobody in
        answer = self.judge.who(using, table, bucket)
        if command == "update" and check:
            # This is about the new row. With `using (true)`, people can take over any old row.
            new_row = self.judge.who(check, table, bucket)
            answer = min(answer, Answer.ACCOUNT if new_row is Answer.OWN else new_row)
        return answer

    # --- Views and files ---

    def _view_answer(self, name: str, view: View) -> Answer:
        table = self.db.schemas.get("public", {}).get(name)
        blocked = table.blocked if table else set()
        answer = _cap(VISITORS - blocked)
        if "union" in view.query:
            return min(answer, Answer.UNSURE) if UID in simplify(view.query) else answer
        if condition := _where(view.query):
            answer = min(answer, self.judge.who(condition))
        return min(answer, self._table_answer(view.query, "select")) if view.invoker else answer

    def _table_answer(self, words: list[str], command: str) -> Answer:
        """RLS of the table that this statement is about."""
        marker = {"insert": "into", "update": "update"}.get(command, "from")
        if marker not in words:
            return Answer.EVERYONE
        name = table_name(words[words.index(marker) + 1 :])
        table = self.db.schemas.get("public", {}).get(name)
        if (name, command) not in self._tables:
            use = self._table_use(name, table, command) if table else None
            self._tables[name, command] = use
        use = self._tables[name, command]
        return use.answer if use else Answer.UNSURE

    def _bucket_doors(self) -> Iterator[Door]:
        objects = self.db.schemas.get("storage", {}).get("objects")
        policies = list(objects.policies.values()) if objects else []
        buckets = dict(self.extras.buckets)
        for policy in policies:
            for clause in policy.clauses.values():
                for name in _bucket_names(clause):
                    buckets.setdefault(name, Bucket(policy.place))
        if policies and not 0 < len(buckets) * len(policies) < MAX_BUCKET_RULES:
            place = policies[0].place
            uses = {c: self._policies(policies, c, "objects", place) for c in USES}
            if buckets:  # far too many
                uses = {c: Use(Answer.UNSURE, *place) for c in USES}
                buckets = {}
            yield from table_doors("uploaded files", uses)
        for name, bucket in buckets.items():
            uses = {
                command: self._policies(policies, command, "objects", bucket.place, name)
                for command in USES
            }
            if bucket.public:
                uses["select"] = Use(Answer.EVERYONE, *bucket.place)
            elif not bucket.created:  # it may be public: the SQL files don't say
                read = uses["select"]
                uses["select"] = read._replace(answer=max(read.answer, Answer.UNSURE))
            yield from table_doors(f"storage bucket {name}", uses)

    # --- Functions ---

    def _body(self, function: Function, depth: int) -> tuple[Answer, Answer, Does]:
        """Who is not refused, who gets something done, and what is the worst it does?"""
        key = (id(function), depth)
        if key not in self._bodies:
            self._bodies[key] = self._read_body(function, depth)
        return self._bodies[key]

    def _read_body(self, function: Function, depth: int) -> tuple[Answer, Answer, Does]:
        language = " ".join(function.words)
        if not function.readable or not re.search(r"language [\"']?(?:sql|plpgsql)\b", language):
            return Answer.EVERYONE, Answer.UNSURE, Does.CHANGES
        definer = "security definer" in language  # skips RLS
        guard, nested = Answer.EVERYONE, 0
        done: list[tuple[str, Answer]] = []  # what each statement does, and for whom
        body = _with_variables(function.body)
        no_login = any("if" in s and "@uid is null" in " ".join(s) for s in body)
        for words in body:
            condition = _refuses(words)
            first = nested == 0 and all(command == "select" for command, _ in done)
            if condition and first:
                guard = min(guard, self._not(condition, no_login))
            nested += _nesting(words)
            command = _command(words)
            for name, args in _calls(words):
                inner = self.extras.functions.get(name)
                if inner and inner is not function and depth < 2:
                    refuses, answer, does = self._body(inner, depth + 1)
                    if "perform" in words[:2] and first:  # perform check_admin()
                        guard = min(guard, refuses)
                    kind = {Does.CHANGES: "update", Does.DELETES: "delete"}.get(does)
                    if kind:
                        done.append((kind, min(answer, Answer.OWN) if UID in args else answer))
            if command:
                answer = self._statement(words, command)
                if not definer and command != "execute":
                    answer = min(answer, self._table_answer(words, command))
                done.append((command, answer))
        writes = [answer for command, answer in done if command != "select"]
        answers = writes or [answer for _, answer in done]
        answer = max(answers, default=Answer.EVERYONE)
        if answer is Answer.EVERYONE and Answer.OWN in writes:
            answer = Answer.UNSURE  # one of the changes needs an account
        commands = {command for command, _ in done}
        does = Does.SHOWS
        if commands:
            does = Does.CHANGES if writes else Does.READS
            does = Does.DELETES if "delete" in commands else does
        return guard, min(guard, answer), does

    def _statement(self, words: list[str], command: str) -> Answer:
        if command == "insert" and UID in words:
            return Answer.OWN
        condition = _where(words)
        if condition and self._asks_who(condition):
            return self.judge.who(condition)
        return Answer.UNSURE if UID in words else Answer.EVERYONE

    def _asks_who(self, words: list[str]) -> bool:
        functions = self.extras.functions
        return any(word in WHO or word.strip('"') in functions for word in words)

    def _not(self, words: list[str], no_login: bool) -> Answer:
        """Who gets past `if ... then raise exception`? The people for whom it is not true."""
        words = unwrap(words)
        if not self._asks_who(words):
            return Answer.EVERYONE  # such as `p_amount <= 0`
        for operator, pick in (("or", min), ("and", max)):
            parts = split(words, operator)
            if 1 < len(parts) < 50 and "case" not in words:
                return pick(self._not(part, no_login) for part in parts)
        if words[:1] == ["not"]:
            return self.judge.who(words[1:])
        if " ".join(words) == "@uid is null":
            return Answer.ACCOUNT
        for different in ("is distinct from", "< >", "! ="):
            if (at := _find(words, different)) > 0:
                size = len(different.split())
                answer = self.judge.who([*words[:at], "=", *words[at + size :]])
                # Without a login, `auth.uid() <> owner` is null, so nothing is refused.
                sure = no_login or different == "is distinct from" or answer is Answer.EVERYONE
                return answer if sure else Answer.UNSURE
        return Answer.UNSURE


def _cap(roles: set[str]) -> Answer:
    """The most that these roles of Postgres allow."""
    if roles & {"anon", "public"}:
        return Answer.EVERYONE
    return Answer.ACCOUNT if "authenticated" in roles else Answer.CERTAIN


def _bucket_names(clause: list[str]) -> Iterator[str]:
    """`bucket_id = 'photos'` and `bucket_id in ('photos', 'songs')`"""
    for i, word in enumerate(clause):
        if word == "bucket_id":
            for after in clause[i + 1 : i + 20]:
                if after in ("and", "or"):
                    break
                if after[0] == "'":
                    yield after[1:]


def _where(words: list[str]) -> list[str]:
    """The condition of a statement. Only a function's `return (select ...)` hides it."""
    parts = split(words, "where")
    if len(parts) > 1:
        rest = parts[1]
    elif "where" in words:
        rest, depth = words[words.index("where") + 1 :], 0
        for i, word in enumerate(rest):
            depth += (word == "(") - (word == ")")
            if depth < 0:
                rest = rest[:i]
                break
    else:
        return []
    return split(rest, "group", "order", "limit", "returning", "for", "on", "loop", "offset")[0]


def _with_variables(body: list[list[str]]) -> list[list[str]]:
    """Write out `v_user := auth.uid()` and `select role into v_role ...` where they are used."""
    known: dict[str, list[str]] = {}
    new = []
    left = MAX_WRITTEN_OUT
    for statement in body:
        words = simplify(statement)
        size = sum(len(known.get(word, "1")) for word in words)
        left -= size
        if size <= MAX_WORDS and left > 0:
            words = [w for word in words for w in known.get(word, [word])]
        new.append(words)
        if words[-3:] == [":", "=", UID] or words[-2:] == ["default", UID]:
            before = statement[: statement.index(":" if ":" in statement else "default")]
            names = [w for w in before if w not in ("uuid", "declare", "begin", "constant")]
            known.update({names[-1]: [UID]} if names else {})
        elif "into" in statement and "select" in statement and "insert" not in statement:
            into, start = words.index("into"), words.index("select")
            query = words[start:into] + words[into + 2 :]
            if words[into + 2 : into + 3] in (["from"], []) and start < into:
                whole = ["(", *query, ")"] if "from" in query else query[1:]
                known[words[into + 1]] = whole
    return new


def _refuses(words: list[str]) -> list[str]:
    """The condition of `if ... then raise exception` or `if ... then return`."""
    start = 1 if words[:1] == ["begin"] else 0
    if words[start : start + 1] != ["if"] or "then" not in words:
        return []
    then = words.index("then")
    refused = words[then + 1 : then + 2] in (["raise"], ["return"])
    harmless = words[then + 2 : then + 3] in (["notice"], ["warning"], ["log"], ["query"], ["info"])
    return words[start + 1 : then] if refused and not harmless else []


def _nesting(words: list[str]) -> int:
    if words[:1] == ["end"]:
        return -1 if words[1:2] in (["if"], ["loop"], ["case"]) else 0
    if words[:1] in (["elsif"], ["exception"]):
        return 0
    return words.count("loop") + ("if" in words and "then" in words)


def _command(words: list[str]) -> str:
    """What one statement of a function does to the database."""
    found = ""
    for i, word in enumerate(words):
        after = words[i + 1] if i + 1 < len(words) else ""
        if (word == "delete" and after == "from") or word == "truncate":
            return "delete"
        if word == "insert" and after == "into":
            found = "insert"
        elif word == "update" and "set" in words[i:] and words[i - 1 : i] not in (["do"], ["for"]):
            found = found or "update"
        elif word == "execute":
            return "execute"  # SQL that is put together while it runs
    if not found and "select" in words and "from" in words[words.index("select") :]:
        return "select"
    return found


def _calls(words: list[str]) -> Iterator[tuple[str, list[str]]]:
    for i, word in enumerate(words[:MAX_WORDS]):
        if words[i + 1 : i + 2] == ["("] and (word[0].isalpha() or word[0] in '_"'):
            yield word.strip('"'), words[i + 2 : i + 200]


def supabase_doors(repo: Repo) -> list[Door]:
    return [door for rules in databases(repo) for door in Supabase(rules).doors()]
