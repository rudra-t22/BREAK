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
from breaksec.doors._js_checks import Checks, Place, Scope
from breaksec.doors._js_code import Span, expression_end
from breaksec.doors._js_pass import Pass

_NO, _SELF, _MINE = 0, 1, 2  # is the visitor in it: no, only their own account, yes
_ANY_TABLE = "*"
_RANK = {does: number for number, does in enumerate(Does)}


class Use(NamedTuple):
    does: Does
    table: str
    who: int = _NO
    ruled: bool = False  # the database's own rules (RLS) decide who gets which rows


# Calls that threat 2 doesn't look for. A group is the table.
_ON = r"\b(?:batch|tx|trx|transaction|t|\w*[rR]ef)\."  # Firestore
_REF = r"\.(?:ref|child)\([^()]{0,200}\)[^;]{0,200}?\."  # Firebase's Realtime Database
_WITH = r"[\"'`]\s{0,99}(?i:with)\s[^\"'`]{1,2000}?\b"
_STORAGE = r"|\.storage[\s\S]{0,80}?\."
_MORE = (
    (Does.DELETES, re.compile(
        r"\.(?:destroy|deleteOne|deleteMany|deleteFrom)\(\s*[\"']?(\w*)|\b(?:deleteUser|unlink)\("
        rf"|{_ON}(?:delete|remove)\(|{_REF}remove\(|{_WITH}(?i:delete\sfrom)\s(\w+)"
        rf"{_STORAGE}remove\(")),
    (Does.CHANGES, re.compile(
        r"\.(?:insertInto|updateTable|bulkCreate|bulkWrite|insertOne|updateOne)\(\s*[\"']?(\w*)"
        rf"|{_ON}(?:set|update|create|add|push)\(|{_REF}(?:set|update|push|transaction)\("
        rf"|{_WITH}(?i:insert\sinto|update)\s(\w+)|\b\w{{1,40}}\.save\(\s*(?:\{{[^{{}}]*\}})?\s*\)"
        r"|\b(?:setCustomUserClaims|updateUser\w{0,10}|createUser|PutObjectCommand|writeFile"
        rf"|refunds\.create)\(|\b(?:kv|redis)\.(?:set|del|incr)\w{{0,10}}\({_STORAGE}upload\(")),
    (Does.READS, re.compile(
        r"\b(?:\w*[pP]risma|db|tx)\.(\w+)\.(?:count|aggregate|groupBy)\(|\.\$?queryRaw\w{0,10}[(`]"
        r"|\.(?:selectFrom|findAll|findAndCountAll|countDocuments)\(\s*[\"']?(\w*)|\bget\(\s*ref\("
        rf"|{_REF}(?:get|once)\(|{_ON}(?:get|once)\(|\.collection\([^()]{{1,100}}\)[^;]{{0,300}}?\.get\("
        rf"|\.rpc\(\s*[\"'](\w+)|\b(?:kv|redis)\.h?(?:get|keys)\w{{0,10}}\("
        rf"{_STORAGE}(?:download|createSignedUrl|list)\(")),
)  # fmt: skip

# Whose id is stored here is not the owner: approved_by, reviewerId
_ACTED = re.compile(
    r"(?i)(?!(?:created|posted|submitted|requested|owned|booked|used|uploaded|added|taken|claimed"
    r"|redeemed|made)_?by)\w*(?:_by|[a-z]By(?:Id)?)$|(?:approver|reviewer|editor|admin|staff)_?(?:id)?$"
)
_LOG = re.compile(
    r"(?i)(?:\w*(?:_|[a-z](?=[A-Z])))?(?:audit\w*|logs?|activit(?:y|ies)|histor(?:y|ies))$"
)
_PEOPLE = re.compile(
    r"(?i)user|profile|account|session|member(?!ship)|token|login|role|customer|staff|people"
    r"|person|player|client|owner"
)
_ID = re.compile(r"(?i)(?:_?id|uid|uuid|email|sub|(?:clerk|auth)_?(?:user_?)?(?:id|uid))$")
# The column before a value: `userId: user.id`, eq(orders.userId, user.id), "user_id = ${"
_COLUMN = re.compile(
    r"(?:[\"'`]?(\w{1,60})[\"'`]?\s*:\s*|\(\s*[\"'`]([\w.]{1,60})[\"'`]\s*,\s*(?:[\"'`]==[\"'`]"
    r"\s*,\s*)?|\(\s*\w{1,40}\.(\w{1,60})\s*,\s*|\b(\w{1,60})\"?\s*=\s*\$\{\s*)"
    r"(?:\{\s*(?:equals|\$?in|has|connect|id)\s*:\s*){0,2}(?:(?:\w+\.)?\w+\(\s*)?[(\[!]*$"
)
_SECRET_KEY = re.compile(r"(?i)service_?role|secret_?key|service_?key|supabase_secret")
MAX_HELPERS = 2  # deep
MAX_USES = 60  # in one function; only matters in hostile files


class Data:
    """Finds the uses of data in the code of one repo, and remembers them."""

    def __init__(self, checks: Checks) -> None:
        self.checks, self.repo = checks, checks.repo
        self._known: dict[tuple, frozenset[Use]] = {}

    def behind(self, places: list[Place], skip: tuple[Span, ...]) -> tuple[Does, bool, bool]:
        """(the worst thing that this code does, does it use who is asking, do the database's
        own rules guard everything that it does)"""
        uses = {use for place in places for use in self._uses(place, frozenset(), 0, skip)}
        asks = {use for use in uses if use.table == _ANY_TABLE}  # canEdit(user, postId)
        uses -= asks
        real = {u for u in uses if not _LOG.match(u.table)} or uses
        if not real:
            return Does.SHOWS, False, False
        does = max((u.does for u in real), key=_RANK.get)
        worst = {u for u in real if u.does in (Does.CHANGES, Does.DELETES)} or real
        tables = {u.table for u in worst if u.table}
        # The change itself, or `find({ id, userId })` in the same table before it
        mine = any(u.who == _MINE and (u in worst or not tables or u.table in tables) for u in real)
        only_account = all(u.who for u in worst)  # their own profile, and nothing else
        return does, bool(asks) or mine or only_account, all(u.ruled for u in worst)

    def _uses(
        self, place: Place, given: frozenset[str], depth: int, skip: tuple[Span, ...] = ()
    ) -> frozenset[Use]:
        key = place, given, skip
        if key in self._known:
            return self._known[key]
        self._known[key] = frozenset()
        scope = self.checks.scope(place, given)
        actions = INLINE_ACTION.finditer(scope.code, scope.start + 1, scope.end)
        skip += tuple((m.start(), scope.source.pairs.get(m.start(2), m.end())) for m in actions)
        found = {u for at, u in self._direct(scope) if not any(a <= at < b for a, b in skip)}
        for name, at, stop in scope.calls() if depth < MAX_HELPERS else ():
            if len(found) > MAX_USES or any(a <= at < b for a, b in skip):
                continue
            if scope.asks_about(name, at, stop):
                found.add(Use(Does.READS, _ANY_TABLE, _MINE))
            for helper in self.checks.declared(place[0], name)[:3]:
                itself = helper[0] == place[0] and helper[1] <= scope.start < helper[2]
                if itself or parse(self.repo.files[helper[0]]).is_client:
                    continue
                inner = self._uses(helper, scope.given_to(at, stop, helper), depth + 1)
                if inner and self._looks_up_visitor(helper):
                    # Reading the session or the account only tells who is asking.
                    reads = Does.READS
                    inner = {u for u in inner if u.does is not reads or not _PEOPLE.search(u.table)}
                found |= inner
        worst_first = sorted(found, key=lambda u: (-_RANK[u.does], u.table, u.who))
        self._known[key] = frozenset(worst_first[:MAX_USES])
        return self._known[key]

    def _looks_up_visitor(self, helper: Place) -> bool:
        scope = self.checks.scope(helper)
        proves = scope.once(("answer", True, ""), lambda: scope.answer(True, ""))
        return max(proves, self.checks.wall(helper, "guard")) >= Pass.ACCOUNT

    def _direct(self, scope: Scope) -> Iterator[tuple[int, Use]]:
        """The database calls in this code itself."""
        source, start, end = scope.source, scope.start, scope.end
        seen: list[Span] = []
        for query in [*queries(source, start, end), *sql_queries(source, start, end)][:200]:
            if query.table.isupper():  # STYLES.find(...) is a list in the code
                continue
            stop = expression_end(source, query.start, end)
            seen.append((query.start, stop))
            does = Does.CHANGES if query.writes else Does.READS
            does = Does.DELETES if re.search(r"(?i)delete|remove", query.method) else does
            who = self._tie(scope, query.start, stop, query.table)
            for column, at in (*query.filters, *query.sets):
                if scope.is_who(at, expression_end(source, at, min(stop + 400, len(scope.bare)))):
                    who = max(who, _kind(column, query.table))
            ruled = query.supabase and not self._skips_rules(scope, query.start)
            if ruled:
                rules = rules_for(self.repo, app_of(self.repo, scope.path)[0])
                rule = rules.who(query.table, query.method)
                if rule in (Who.OWNER, Who.RULE) or rule is Who.UNKNOWN and does is Does.READS:
                    who = _MINE
                ruled = rule not in (Who.OPEN, Who.UNKNOWN)
            yield query.start, Use(does, query.table, who, ruled)
        for does, pattern in _MORE:
            for match in islice(pattern.finditer(scope.code, start, end), 50):
                if any(a <= match.start() < b for a, b in seen):
                    continue
                table = next(filter(None, match.groups()), "")
                first = max(scope.bare.rfind(c, start, match.start()) for c in ";{}\n") + 1
                stop = max(expression_end(source, max(first, start), end), match.end())
                in_sql = match[0][0] in "\"'`"
                if in_sql:  # query(`with ...`, [id]): a list of values, without columns
                    opener = scope.bare.rfind("(", start, match.start())
                    text_end = scope.bare.find(match[0][0], match.start() + 1, end)
                    stop = max(source.pairs.get(opener, stop), text_end)
                who = self._tie(scope, max(first, start), stop, table)
                yield match.start(), Use(does, table, _MINE if in_sql and who else who)

    def _skips_rules(self, scope: Scope, at: int) -> bool:
        """Is this Supabase client made with the secret key, which ignores the database's rules?"""
        client = re.compile(r"[\s(]*(?:await\s+)?([\w.]+)").match(scope.code, at)
        name = client[1].partition(".from")[0] if client else ""
        if re.match(r"(?:context|ctx|locals|event)\.", name):
            return False
        made = scope.origin(name)  # const db = await createClient()
        call = re.match(r"\s*(?:await\s+)?(\w+)\(", made)
        code = scope.origin(call[1]) if call else made
        if re.search(r"(?i)admin|service", name) or _SECRET_KEY.search(f"{made} {code}"):
            return True
        return code == made and _skips_rls(self.repo, scope.path, scope.source)

    def _tie(self, scope: Scope, start: int, end: int, table: str) -> int:
        """Is the visitor in this database call, and as what?"""
        found, code = _NO, scope.code
        for a, b in scope.visitors_in(start, end):
            if not scope.is_id(a, b) or re.match(r"\s*[=(]", code[b : b + 20]):
                continue
            column = _COLUMN.search(code[max(a - 160, start) : a])
            name = next(filter(None, column.groups()), "") if column else code[a:b]
            name = "" if not column and code[a - 2 : a] == "${" else name
            found = max(found, _kind(name.rpartition(".")[2], table))
        return found


def _kind(column: str, table: str) -> int:
    if _ACTED.match(column):
        return _NO
    if not _ID.match(column):
        return _MINE
    # The row with their own id is their account, whatever the table is called.
    return _SELF if "mail" not in column.lower() or _PEOPLE.search(table) else _MINE
