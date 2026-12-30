"""What does the code behind a door do with data, and does it use who is asking?

Follows the handler into its helpers. Each database call becomes a `Use`: what it does, with
which table, and whether the visitor is in it (`where userId = session.user.id`).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice
from typing import NamedTuple

from breaksec.checks.auth._app_kind import app_of
from breaksec.checks.auth._policies import Who, rules_for
from breaksec.checks.auth._t01_code import INLINE_ACTION, parse
from breaksec.checks.auth._t02_database import queries
from breaksec.checks.auth._t02_sql import sql_queries
from breaksec.checks.auth.t02_object_owner import _skips_rls
from breaksec.doors._door import Does
from breaksec.doors._js_code import Span, expression_end
from breaksec.doors._js_guards import Guards, Scope
from breaksec.doors._js_values import Pass
from breaksec.doors._js_words import NOT_WHO

_NO, _SELF, _MINE = 0, 1, 2  # is the visitor in it: no, only their own account, yes
_RANK = {does: number for number, does in enumerate(Does)}


class Use(NamedTuple):
    does: Does
    table: str
    who: int = _NO
    ruled: bool = False  # the database's own rules (RLS) decide who gets which rows


# Database calls that threat 2 doesn't need: (what it does, how it looks). The group is the table.
_MORE = (
    (Does.DELETES, re.compile(
        r"\.(?:destroy|deleteOne|deleteMany|deleteFrom|findByIdAndDelete|findOneAndDelete)\(\s*[\"']?(\w*)"
        r"|\b(?:batch|tx|trx|transaction|t|\w*[rR]ef)\.(?:delete|remove)\("
        r"|\.ref\([^()]{0,200}\)[^;]{0,200}?\.remove\("
        r"|[\"'`]\s{0,99}(?:with|WITH)\s[^\"'`]{1,2000}?\b(?:delete\sfrom|DELETE\sFROM)\s(\w+)"
        r"|\b(?:deleteUser|DeleteObjectCommand|unlink)\("
        r"|\.storage[\s\S]{0,80}?\.remove\(")),
    (Does.CHANGES, re.compile(
        r"\.(?:insertInto|updateTable|replaceInto|bulkCreate|bulkWrite|insertMany|insertOne|updateOne|updateMany)\(\s*[\"']?(\w*)"
        r"|\b(?:batch|tx|trx|transaction|t|\w*[rR]ef)\.(?:set|update|create|add|push)\("
        r"|\.ref\([^()]{0,200}\)[^;]{0,200}?\.(?:set|update|push|transaction)\("
        r"|\.child\([^()]{0,100}\)\.(?:set|update|push)\("
        r"|[\"'`]\s{0,99}(?:with|WITH)\s[^\"'`]{1,2000}?\b(?:insert\sinto|INSERT\sINTO|update|UPDATE)\s(\w+)"
        r"|\b\w{1,40}\.save\(\s*(?:\{[^{}]*\})?\s*\)"
        r"|\b(?:setCustomUserClaims|updateUserById|updateUserMetadata|updateUser|createUser|inviteUserByEmail"
        r"|PutObjectCommand|writeFile|writeFileSync)\("
        r"|\.storage[\s\S]{0,80}?\.(?:upload|createSignedUploadUrl)\("
        r"|\brefunds\.create\(|\b(?:kv|redis)\.(?:set|del|incr|hset|lpush|rpush|zadd|sadd)\w{0,10}\(")),
    (Does.READS, re.compile(
        r"\b(?:\w*[pP]risma|db|tx)\.(\w+)\.(?:count|aggregate|groupBy)\("
        r"|\.(?:selectFrom|findAll|findAndCountAll|findByPk|countDocuments)\(\s*[\"']?(\w*)"
        r"|\.ref\([^()]{0,200}\)[^;]{0,60}?\.(?:get|once)\(|\bget\(\s*ref\("
        r"|\b(?:tx|trx|transaction|t|\w*[rR]ef)\.(?:get|once)\("
        r"|\.rpc\(\s*[\"'](\w+)|\.\$?queryRaw\w{0,10}[(`]|\.collection\([^()]{1,100}\)[^;]{0,300}?\.get\("
        r"|\bGetObjectCommand\(|\.storage[\s\S]{0,80}?\.(?:download|createSignedUrl|list)\("
        r"|\b(?:kv|redis)\.(?:get|hget|hgetall|lrange|zrange|smembers|keys)\(")),
)  # fmt: skip
_WORDS = re.compile(
    r"\.(?:destroy|delete|remove|del|insert|update|replace|bulk|set|push|save|select|find|aggregate|count"
    r"|get|once|rpc|storage|ref|create|add|incr|\$?query|kv|redis)|Command\(|unlink|writeFile|deleteUser|User"
)
_MODEL_CHAIN = re.compile(r"\b(?:db|knex|trx|k)\(\s*[\"'](\w{1,60})[\"']\s*\)([^;]{0,1500})")

# Whose id is stored here is not the owner: approved_by, reviewerId
_ACTED = re.compile(
    r"(?i)^(?!created_?by|posted_?by|submitted_?by|requested_?by|owned_?by|booked_?by|used_?by|uploaded_?by|added_?by|taken_?by|claimed_?by|redeemed_?by|made_?by)"
    r"\w*(?:_by|[a-z]By(?:Id)?)$|^(?i:approver|reviewer|editor|updater|handler|moderator|actor|admin|staff)_?(?:id)?$"
)
_LOG = re.compile(
    r"(?i)(?:^|_|[a-z](?=[A-Z]))?(?:audit|log|logs|activit(?:y|ies)|histor(?:y|ies)|event_?logs?)$"
)
_PEOPLE = re.compile(
    r"(?i)user|profile|account|session|member(?!ship)|token|login|role|customer|staff|people|person|player|client|owner"
)
_ID = re.compile(
    r"(?i)^(?:_?id|uid|uuid|email|sub|(?:clerk|auth|external|supabase|firebase)_?(?:user_?)?(?:id|uid))$"
)
# The column before a value: `userId: user.id`, eq(orders.userId, user.id), "user_id = ${"
_COLUMN = re.compile(
    r"(?:[\"'`]?(\w{1,60})[\"'`]?\s*:\s*|\(\s*[\"'`]([\w.]{1,60})[\"'`]\s*,\s*(?:[\"'`][=<>]{1,2}[\"'`]\s*,\s*)?"
    r"|\(\s*\w{1,40}\.(\w{1,60})\s*,\s*|\b(\w{1,60})\"?\s*=\s*\$\{\s*)"
    r"(?:\{\s*(?:equals|\$?eq|\$?in|has|connect|id)\s*:\s*){0,2}(?:(?:\w+\.)?\w+\(\s*)?[(\[!]*$"
)
_SECRET_KEY = re.compile(r"(?i)service_?role|secret_?key|service_?key|supabase_secret")
_COMPARES = re.compile(r"[!=]==?|\.equals\(|\.includes\(|\w\(")
MAX_HELPERS = 2  # deep
MAX_USES = 60


class Data:
    """Finds the uses of data in the code of one repo, and remembers them."""

    def __init__(self, guards: Guards) -> None:
        self.guards, self.repo = guards, guards.repo
        self._known: dict[tuple, frozenset[Use]] = {}
        self._skips: dict[str, bool] = {}

    def behind(
        self, path: str, spans: list[Span], skip: tuple[Span, ...] = ()
    ) -> tuple[Does, bool, bool]:
        """(the worst thing that this code does, does it use who is asking, do the database's
        own rules guard everything that it does)"""
        uses: set[Use] = set()
        for start, end in spans:
            uses |= self._uses(path, start, end, frozenset(), 0, skip)
        real = {u for u in uses if not _LOG.search(u.table)} or uses
        if not real:
            return Does.SHOWS, False, False
        does = max((u.does for u in real), key=_RANK.get)
        worst = {u for u in real if _RANK[u.does] >= _RANK[Does.CHANGES]} or real
        tables = {u.table for u in worst if u.table}
        mine = any(u.who == _MINE for u in worst)
        # `find({ id, userId })` and then `delete({ id })`
        mine = mine or any(u.who == _MINE and u.table in tables for u in real)
        # A file or another call without a table, after `if (!mine) return`
        mine = mine or (not tables and any(u.who == _MINE for u in real))
        # Their own profile, and nothing else
        mine = mine or all(u.who for u in worst)
        return does, mine, all(u.ruled for u in worst)

    def _uses(
        self,
        path: str,
        start: int,
        end: int,
        given: frozenset[str],
        depth: int,
        skip: tuple[Span, ...] = (),
    ) -> frozenset[Use]:
        key = path, start, end, given, skip
        if key in self._known:
            return self._known[key]
        self._known[key] = frozenset()
        self.guards.steps += 1
        scope = self.guards.scope(path, start, end, given)
        actions = INLINE_ACTION.finditer(scope.source.code, start + 1, end)
        skip += tuple((m.start(), scope.source.pairs.get(m.start(2), m.end())) for m in actions)
        found = {u for at, u in self._direct(scope) if not any(a <= at < b for a, b in skip)}
        for name, at, stop in scope.calls() if depth < MAX_HELPERS else ():
            if len(found) > MAX_USES or any(a <= at < b for a, b in skip):
                continue
            for file, a, b in self.guards.declared(path, name)[:3]:
                if (file == path and a <= start < b) or parse(self.repo.files[file]).is_client:
                    continue
                inner = self._uses(file, a, b, scope.given_to(at, stop, file, a), depth + 1)
                if inner and self._looks_up_visitor(file, a, b):
                    # Reading the session or the account only tells who is asking.
                    inner = {
                        u for u in inner if u.does is not Does.READS or not _PEOPLE.search(u.table)
                    }
                found |= inner
        self._known[key] = frozenset(islice(sorted(found, key=lambda u: -_RANK[u.does]), MAX_USES))
        return self._known[key]

    def _looks_up_visitor(self, path: str, start: int, end: int) -> bool:
        return (
            self.guards.proves(path, start, end, True, "", 1) >= Pass.ACCOUNT
            or self.guards.wall(path, start, end, "guard") >= Pass.ACCOUNT
        )

    def _direct(self, scope: Scope) -> Iterator[tuple[int, Use]]:
        """The database calls in this code itself."""
        source, start, end = scope.source, scope.start, scope.end
        if (
            not _WORDS.search(source.code, start, end)
            and "sql" not in source.code[start:end].lower()
        ):
            if not re.search(
                r"(?i)[\"'`]\s*(?:select|insert|update|delete|with)\s", source.code[start:end]
            ):
                return
        seen: list[Span] = []
        for query in [*queries(source, start, end), *sql_queries(source, start, end)][:200]:
            if query.table.isupper():  # STYLES.find(...) is a list in the code
                continue
            stop = expression_end(source, query.start, end)
            seen.append((query.start, stop))
            does = Does.CHANGES if query.writes else Does.READS
            if re.search(r"(?i)delete|remove", query.method):
                does = Does.DELETES
            who = self._tie(scope, query.start, stop, query.table)
            if query.sets or query.filters:
                for column, at in (*query.filters, *query.sets):
                    if at and scope.is_who(at, _value_end(source, at, stop + 400)):
                        who = max(who, _kind(column, query.table))
            ruled = query.supabase and not self._skips_rules(scope, query.start)
            if ruled:
                rule = rules_for(self.repo, app_of(self.repo, scope.path)[0]).who(
                    query.table, query.method
                )
                if rule is Who.UNKNOWN:
                    who = max(who, _MINE if does is Does.READS else _NO)
                elif rule in (Who.OWNER, Who.RULE):
                    who = _MINE
                ruled = rule not in (Who.OPEN, Who.UNKNOWN)
            yield query.start, Use(does, query.table, who, ruled)
        for match in islice(_MODEL_CHAIN.finditer(source.code, start, end), 50):  # knex
            does = Does.READS
            if re.search(r"\.(?:insert|update|increment|decrement)\(", match[2]):
                does = Does.CHANGES
            if re.search(r"\.(?:del|delete)\(", match[2]):
                does = Does.DELETES
            stop = expression_end(source, match.start(), end)
            yield (
                match.start(),
                Use(does, match[1], self._tie(scope, match.start(), stop, match[1])),
            )
        for does, pattern in _MORE:
            for match in islice(pattern.finditer(source.code, start, end), 50):
                if any(a <= match.start() < b for a, b in seen):
                    continue
                table = next(filter(None, match.groups()), "")
                first = max(source.bare.rfind(c, start, match.start()) for c in ";{}\n") + 1
                stop = max(expression_end(source, max(first, start), end), match.end())
                before = len(source.bare[start : match.start()].rstrip()) + start - 1
                if match[0][0] in "\"'`" and source.bare[before] == "(":  # query(`with ...`, [id])
                    stop = source.pairs.get(before, stop)
                who = self._tie(scope, max(first, start), stop, table)
                if (
                    match[0][0] in "\"'`" and who
                ):  # with ... update: a list of values, without columns
                    who = _MINE
                yield match.start(), Use(does, table, who)

    def _skips_rules(self, scope: Scope, at: int) -> bool:
        """Is this Supabase client made with the secret key, which ignores the database's rules?"""
        client = re.compile(r"[\s(]*(?:await\s+)?([\w.]+)").match(scope.source.code, at)
        name = client[1].partition(".from")[0] if client else ""
        if re.search(r"(?i)admin|service", name):
            return True
        if re.match(r"(?:context|ctx|locals|event)\.", name):
            return False
        root = name.partition(".")[0]
        if root in scope.values:
            made = scope._origin(root)
            if re.search(r"(?i)service|admin|secret", made):
                return True
            call = re.match(r"\s*(?:await\s+)?(\w+)", made)
            root = call[1] if call else root
        for file, start, end in self.guards.declared(scope.path, root)[:3]:
            return bool(_SECRET_KEY.search(parse(self.repo.files[file]).code, start, end))
        path = scope.path
        if path not in self._skips:
            self._skips[path] = _skips_rls(self.repo, path, parse(self.repo.files[path]))
        return self._skips[path]

    def _tie(self, scope: Scope, start: int, end: int, table: str) -> int:
        """Is the visitor in this database call, and as what?"""
        found, code = _NO, scope.source.code
        for a, b in scope.visitors_in(start, end):
            after = code[b : b + 20]
            if NOT_WHO.search(code[a:b]) or NOT_WHO.match(after) or re.match(r"\s*[=(]", after):
                continue
            before = _COLUMN.search(code[max(a - 160, start) : a])
            is_sql = code[a - 2 : a] == "${"
            name = (
                next(filter(None, before.groups()), "") if before else "" if is_sql else code[a:b]
            )
            found = max(found, _kind(name.rpartition(".")[2], table))
        return found

    def compares_owner(self, path: str, spans: list[Span]) -> bool:
        """if (order.userId !== user.id): the code asks whose it is."""
        for start, end in spans:
            scope = self.guards.scope(path, start, end)
            for condition, body, _ in scope._ifs():
                if scope.asks_about(*condition) and scope.refuses(body):
                    return True
                if _COMPARES.search(scope.source.bare, *condition):
                    if scope.prove(*condition, False, None, 0) is Pass.OWNER:
                        return True
        return False


def _value_end(source, at: int, limit: int) -> int:
    return expression_end(source, at, min(limit, len(source.bare)))


def _kind(column: str, table: str) -> int:
    if _ACTED.match(column):
        return _NO
    if not _ID.match(column):
        return _MINE
    # The row with their own id is their account, whatever the table is called.
    return _SELF if "mail" not in column.lower() or _PEOPLE.search(table) else _MINE
