"""Does the code ask whose object it is, in words that threat 2 doesn't know?

`user.id` and `owner_id` are easy. But an app can call its people `req.maker` or `c.get("me")`, and
its columns `receiver` or `written_by`. `doors` follows such names to the login, so this asks there.
For one database call it counts if

1. the call itself only finds rows of the visitor: where: { id, receiver: me.id }
2. the row is compared with the visitor, and everybody else is sent away, before it is used
3. the same id went through 1 or 2 before, here or in a helper that throws: await needMine(id)
4. it only finds what its owner has shared with everyone: where id = ? and shared = 1
"""

from __future__ import annotations

import re
from functools import lru_cache
from itertools import islice

from breaksec.checks.auth._t01_code import Piece, bound_names
from breaksec.checks.auth._t02_database import Query
from breaksec.doors._js_checks import Checks, Scope
from breaksec.doors._js_code import always_leaves, expression_end, ifs, split_on
from breaksec.doors._js_pass import Pass
from breaksec.models import Repo

# Whose id is stored here is not the owner: approved_by, reviewerId
_ACTED = re.compile(
    r"(?i)(?!(?:created|posted|submitted|requested|owned|booked|used|uploaded|added|taken|claimed"
    r"|redeemed|made)_?by)\w*(?:_by|[a-z]By(?:Id)?)$|(?:approver|reviewer|editor|admin|staff)_?(?:id)?$"
)
_EITHER = re.compile(r"\bOR\s*:|\bor\(|\.or(?:Where)?\(|\$or\b|(?i:\swhere\s[^\"'`]{0,500}\sor\s)")
_OWN_ID = re.compile(r"(?i)_?id$|^uuid$")
_NOT = re.compile(r"\bnot\(|\bNOT\b|\$(?:ne|nor|nin|not)\b|<>|!=")
_INTO = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,80}|\{[^{}]{1,300}\}|\[[^\[\]]{1,200}\])(?:\s*:[^=;\n]{1,200})?"
    r"\s*=\s*\(?\s*(?:await\s+)?\(?\s*$"
)
_ALIAS = re.compile(r"\s*(\w+)(?:\??\.(?:data|rows))?(?:\??\.?\[0\])?\s*;?\s*")
_ANSWERS = re.compile(
    r"\b(?:res|reply|response)(?:\.(?:status|code|type)\([^()]*\))?\.(?:json|send|end|write|render)\("
)
# A flag that the owner of a thing sets, to show it to everyone
_SHARED = re.compile(r"(?i)(?:is_?)?(?:shared|public|published|listed)$")
_SHARED_IN_SQL = re.compile(
    r"(?i)\b(?:is_)?(?:shared|public|published|listed)\s*(?:=|\bis\b)\s*(?:1|true)\b"
    r"|\bvisibility\s*=\s*'public'"
)
_TRUE = re.compile(r"\s*(?:true|1)\s*(?=[,})\n])")
_PUBLIC = re.compile(r"\s*[\"'`](?:public|published)[\"'`]\s*(?=[,})\n])")

MAX_CALLS = 100  # in one function. With more, nothing is proven: only hostile files have them


class Owners:
    def __init__(self, checks: Checks) -> None:
        self.checks = checks

    def asked(self, path: str, piece: Piece, query: Query, calls: list[Query]) -> bool:
        """Does this code only reach objects of the visitor with this database call?"""
        if len(calls) > MAX_CALLS:
            return False
        scope = self.checks.scope((path, piece.start, piece.end))
        if self._is_theirs(scope, query) or _is_shared(scope, query):
            return True
        row = _names(scope, query)
        if not query.writes and _others_leave(scope, query, row):
            return True
        return self.asked_before(scope, query, calls)

    def _is_theirs(self, scope: Scope, query: Query) -> bool:
        """where: { id, receiver: me.id }. Not `id: me.id`: that is their own account."""
        text = scope.code[query.start : _end(scope, query)]
        if _EITHER.search(text) or _NOT.search(text):
            return False
        return any(
            not _OWN_ID.fullmatch(column)
            and not _ACTED.match(column)
            and scope.bare[at] != "{"
            and scope.is_who(at, expression_end(scope.source, at, scope.end))
            for column, at in query.filters
        )

    def asked_before(self, scope: Scope, query: Query, calls: list[Query]) -> bool:
        """Did this id, or the row that it comes from, go through such a check earlier on?"""
        wanted = [_text(scope, at) for column, at in query.filters if _OWN_ID.search(column)]
        if not wanted or len(calls) > MAX_CALLS:
            return False
        for first in calls:  # const mine = ...; if (!mine) return ...; update(... mine.id)
            if first.start >= query.start or first.writes:
                continue
            row, same = _names(scope, first), [_text(scope, at) for _, at in first.filters]
            same = same if first.table == query.table else []
            if not all(w in same or w in {f"{name}.id" for name in row} for w in wanted):
                continue
            if _others_leave(scope, first, row, query.start):
                return True
            if self._is_theirs(scope, first) and _nothing_leaves(scope, first, row, query.start):
                return True
        for name, at, stop, given in _handed_over(scope):  # await needMine(id)
            if at < query.start and all(w in given for w in wanted) and scope.runs(at):
                if any(a <= at < b for (a, b), _, _ in scope.ifs):
                    continue
                if scope._stops(name, at, stop, "handler") is Pass.OWNER:
                    return True
        return False


def _end(scope: Scope, query: Query) -> int:
    return expression_end(scope.source, query.start, scope.end)


def _parts(scope: Scope, opener: int) -> list[tuple[int, int]]:
    closer = scope.source.pairs.get(opener, opener)
    return split_on(scope.source, opener + 1, closer, ",") if opener >= 0 else []


@lru_cache(maxsize=100)
def _handed_over(scope: Scope) -> list[tuple[str, int, int, list[str]]]:
    """(name, start, end, values) of the calls in this code that get values"""
    found = []
    for name, at, stop in scope.calls()[:1_000]:
        opener = scope.bare.find("(", at, stop)
        if given := [_text(scope, a) for a, _ in _parts(scope, opener)]:
            found.append((name, at, stop, given))
    return found


def _text(scope: Scope, at: int) -> str:
    """The value that starts here, such as `params.id`, without spaces and Number(...)"""
    text = re.sub(r"\s", "", scope.code[at : expression_end(scope.source, at, scope.end)])
    return re.sub(r"^(?:Number|String|parseInt)\((.*)\)$", r"\1", text)


def _names(scope: Scope, query: Query) -> set[str]:
    """The names for the row that this call finds: `const { rows } = ...; const note = rows[0]`"""
    into = _INTO.search(scope.code[max(scope.start, query.start - 400) : query.start])
    names = set(bound_names(into[1])) if into else set()
    for name, (start, end) in scope.spans if names else ():
        alias = _ALIAS.fullmatch(scope.code, start, end)
        if alias and alias[1] in names and start > query.start:
            names.add(name)
    return names - {"error", "err"}


def _leaving(scope: Scope, query: Query, until: int) -> list[tuple[int, int]]:
    """What sends the visitor away between this call and `until`: a and b in `if (a || b) return`"""
    found, last = [], _end(scope, query)
    for condition, body, at in ifs(scope.source, last, until):
        if scope.runs(at) is not True or not always_leaves(scope.source, body):
            continue
        sent = (m.start() for m in islice(_ANSWERS.finditer(scope.bare, last, at), 20))
        if any(scope.runs(place) is True for place in sent):  # too late: it is on its way
            break
        found += split_on(scope.source, *condition, "||")
    return found


def _others_leave(scope: Scope, query: Query, row: set[str], until: int = 0) -> bool:
    """if (!note || note.writtenBy !== me.id) return ..."""
    for start, end in _leaving(scope, query, until or scope.end) if row else ():
        column = re.search(
            rf"(?<![\w.])(?:{'|'.join(map(re.escape, row))})(?:[?!]?\.?\[0\])?(?:[?!]?\.(\w+))+",
            scope.bare[start:end],
        )
        if column and not _ACTED.match(column[1]):
            if scope.prove(start, end, False) is Pass.OWNER:
                return True
    return False


def _nothing_leaves(scope: Scope, query: Query, row: set[str], until: int) -> bool:
    """if (!mine) return ...: who finds no row of their own doesn't come further"""
    empty = re.compile(
        rf"!\s*(?:{'|'.join(map(re.escape, row))})(?:\.length|\.rowCount|\??\.?\[0\])?"
        if row else r"(?!)"
    )  # fmt: skip
    return any(
        empty.fullmatch(scope.bare[start:end].strip())
        for start, end in _leaving(scope, query, until)
    )


def _is_shared(scope: Scope, query: Query) -> bool:
    """where: { id, published: true }. Only for reading: to change it, one still has to own it."""
    text = scope.code[query.start : _end(scope, query)]
    if query.writes or _EITHER.search(text) or _NOT.search(text):
        return False
    if _SHARED_IN_SQL.search(text.lower().partition(" where ")[2].partition(" order by ")[0]):
        return True
    return any(
        _SHARED.match(column) and _TRUE.match(scope.code, at)
        or column.lower() in ("visibility", "status") and _PUBLIC.match(scope.code, at)
        for column, at in query.filters
    )  # fmt: skip


_last: list[tuple[Repo, Owners]] = []


def owners_of(repo: Repo) -> Owners:
    if not _last or _last[0][0] is not repo:
        _last[:] = [(repo, Owners(Checks(repo)))]
    return _last[0][1]
