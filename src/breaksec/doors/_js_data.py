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
from breaksec.checks.auth._routes import split
from breaksec.checks.auth._t01_code import INLINE_ACTION, parse
from breaksec.checks.auth._t02_database import queries
from breaksec.checks.auth._t02_sql import sql_queries
from breaksec.checks.auth.t02_object_owner import _skips_rls
from breaksec.doors._door import Does
from breaksec.doors._js_checks import Checks, Place, Scope
from breaksec.doors._js_code import Span, expression_end
from breaksec.doors._js_pass import Pass
from breaksec.doors._js_teams import compared_with, is_tied, looked_up, seen_by_helper, values_in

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
_EITHER = re.compile(r"\bOR\s*:|\bor\(|\.or(?:Where)?\(|\$or\b|(?i:\swhere\s[^\"'`]{0,500}\sor\s)")
_WHERE = re.compile(r"\bwhere\s*:\s*|\.(?:where|andWhere)\s*(?=\()")
_UPDATES = re.compile(r"\b\w*(?:[uU]pdate|[sS]et|[pP]atch|[mM]erge|[rR]eplace)\w{0,20}(?=\()")
_MEMBER = re.compile(r"(?i)member|collaborator|participant|_users$|_access$")
_MAX_LOOKS = 20_000  # functions, for all doors together
_OTHER_ID = re.compile(r"(?i)(?:params\.|(?:body|query|headers)\..*(?:id|slug|key|code)$)")


class Data:
    """Finds the uses of data in the code of one repo, and remembers them."""

    def __init__(self, checks: Checks) -> None:
        self.checks, self.repo = checks, checks.repo
        self._known: dict[tuple, frozenset[Use]] = {}
        self.looks = 0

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
        found = {u for at, *_, u in self._direct(scope) if not any(a <= at < b for a, b in skip)}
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

    def of_team(self, places: list[Place], team: frozenset[str], skip: tuple[Span, ...]) -> bool:
        """Does this code only change (or show) what belongs to the team that somebody checked?"""
        acts = [act for place in places for act in self._acts(place, team, 0, skip)]
        # Not the log, and not the look at the list of members itself
        real = [(use, tied) for use, tied in acts if not _LOG.match(use.table)]
        real = [a for a in real if a[0].does is not Does.READS or not _MEMBER.search(a[0].table)]
        worst = [act for act in real if act[0].does in (Does.CHANGES, Does.DELETES)] or real
        if worst:
            return all(tied for _, tied in worst)
        # BREAK sees no database here. Does the code use the id of something else?
        scopes = [self.checks.scope(place) for place in places]
        names = {name for s in scopes for name in values_in(s, s.start, s.end)}
        return all(is_tied(name, team) for name in names if _OTHER_ID.match(name))

    def _acts(
        self, place: Place, team: frozenset[str], depth: int, skip: tuple[Span, ...] = ()
    ) -> list[tuple[Use, bool]]:
        """Each use of data, and is it tied to this team?"""
        self.looks += 1
        if self.looks > _MAX_LOOKS:
            return [(Use(Does.DELETES, ""), False)]
        scope = self.checks.scope(place)
        team = compared_with(scope, team)
        steps = [(span[0], span, (rows, use)) for at, span, rows, use in self._direct(scope)
                 if not any(a <= at < b for a, b in skip)]  # fmt: skip
        for name, at, stop in scope.calls() if depth < MAX_HELPERS else ():
            if not any(a <= at < b for a, b in skip):
                steps += [(at, (at, stop), helper) for helper in
                          self.checks.declared(place[0], name)[:1]]  # fmt: skip
        found: list[tuple[Use, bool]] = []
        for _, span, step in sorted(steps, key=lambda step: step[0]):
            if len(step) == 2:
                rows, step = step
                tied = self._chosen_by(scope, span, rows, step.does, team)
                tied = tied or is_tied(self._row(scope, span), team)
                own = step.who and step.does is Does.READS or step.who == _SELF  # their own data
                acts = [(step, tied or own)]
            else:
                itself = step[0] == place[0] and step[1] <= scope.start < step[2]
                if itself or parse(self.repo.files[step[0]]).is_client:
                    continue
                acts = self._acts(step, seen_by_helper(scope, *span, step, team), depth + 1)
                if acts and self._looks_up_visitor(step):
                    reads = Does.READS
                    acts = [
                        a for a in acts if a[0].does is not reads or not _PEOPLE.search(a[0].table)
                    ]
                tied = bool(acts) and all(tied for _, tied in acts)
            found += acts
            if tied:
                team = looked_up(scope, span, team)
            if len(found) > MAX_USES:
                return [*found, (Use(Does.DELETES, ""), False)]
        return found

    def _chosen_by(
        self, scope: Scope, span: Span, rows: tuple[Span, ...], does: Does, team: frozenset[str]
    ) -> bool:
        """Does the team decide which rows this is about? Not in `set team_id = $1 where id = $2`:
        that moves a row of somebody else into the own team."""
        if _EITHER.search(scope.code, *span):  # where: { OR: [{ teamId }, { id }] }
            return False
        found = [m.end() for m in islice(_WHERE.finditer(scope.bare, *span), 20)]
        rows = rows or tuple(  # where: { ... }, and .where("team_id", "=", teamId)
            (at, scope.source.pairs.get(at) or expression_end(scope.source, at, span[1]))
            for at in found
        )
        parts = rows if rows and does is not Does.READS else (span,)
        names = {name for part in parts for name in values_in(scope, *part)}
        if not rows and does is Does.CHANGES:
            for match in islice(_UPDATES.finditer(scope.bare, *span), 20):
                values = split(scope.source, match.end())  # updateDoc(doc(...), { teamId })
                if values and scope.bare[values[-1][0]] == "{":
                    names -= values_in(scope, *values[-1])
        return any(is_tied(name, team) for name in names)

    def _row(self, scope: Scope, span: Span) -> str:
        """The name of the value that this query is, for _js_teams.py"""
        around = [value[0] for _, value in scope.spans if value[0] <= span[0] < value[1]]
        return f"row {scope.path} {max(around)}" if around else ""

    def _direct(self, scope: Scope) -> Iterator[tuple[int, Span, tuple[Span, ...], Use]]:
        """The database calls in this code itself: (where, its code, the values that choose the
        rows, what it does)"""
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
            rows = tuple((at, expression_end(source, at, stop)) for _, at in query.filters[:20])
            use = Use(does, query.table, who, ruled)
            yield query.start, (query.start, stop), rows, use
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
                span = max(first, start), stop
                yield match.start(), span, (), Use(does, table, _MINE if in_sql and who else who)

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
