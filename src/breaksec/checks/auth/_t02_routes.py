"""Threat 2 in the routes of Express, Hono, Fastify and TanStack Start.

The id is in `req.params.id`, and the database call is in the handler, or one step away in a
helper such as `storage.getNote(id)`. Then the finding points at the route, `app.get(...)`,
because that is where a check of the owner is missing.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from breaksec.checks.auth._routes import HelperCall, Route, helper_calls
from breaksec.checks.auth._t01_code import Piece, Source, find_declaration, parse
from breaksec.checks.auth._t01_request import Request
from breaksec.checks.auth._t02_database import Query, queries
from breaksec.checks.auth._t02_owner import owners_of
from breaksec.checks.auth._t02_sql import sql_queries
from breaksec.models import Repo

# req.user.id, req.session.userId, req.user.claims.sub, c.get("userId")
_VISITOR = re.compile(
    r"\breq(?:uest)?[?!]?\.(?:user|session|auth|account|jwt|token|decoded|uid)\w{0,20}"
    r"|\bres\.locals\.\w{1,40}"
    r"|\b(?:c|ctx|context)\.(?:get\(\s?[\"'](?:user|session|auth|jwt|account|uid)|var\.)"
    r"|\b(?:getUser|getAuth|getSession|getCurrentUser|currentUser|auth\.getUser|jwt\.verify)\w*\("
)
_COMPARES = re.compile(r"[!=]==?|\.equals\(")
# Not user.role or user.isActive. Also (req.user as User).id
_ABOUT_WHO = re.compile(
    r"(?i)[\w.?!]{0,200}(?:\sas\s\w{1,40}\)[?!]?\.\w{0,20})?(?:id|email|sub|username)\b"
)
_PATH = re.compile(r"\b[A-Za-z_]\w{0,60}(?:[?!]?\.\w{1,60}){0,5}")
_CHECKS_OWNER = re.compile(
    r"\w{0,40}(?:[oO]wner|[oO]wns|[aA]ccess|[pP]ermission|[bB]elongs|[mM]ember)\w{0,40}$"
)
_OWNED = re.compile(
    r"(?i)user|owner|author|customer|org|team|tenant|member|account|email|[a-z]_?id$"
)
_PEOPLE = re.compile(r"(?i)user|profile|account|customer|member|patient|student|employee|contact")
_COLUMN = re.compile(r"(\w{1,80})\s?:\s?\w{1,40}\(")


def _visitors(request: Request) -> set[str]:
    """Names that hold the signed-in user: const userId = req.user.id."""
    code, names = request.source.code, set()
    for name, at in request.values.items():
        if _VISITOR.search(code[at : request.source.statement_end(at, 200)]):
            names.add(name)
    return names


_PROPERTY = re.compile(r"(?:^|[{,])\s{0,99}\w{1,60}\s?:\s[^?:]{0,200}$")


def _names_visitor(source: Source, start: int, end: int, visitors: set[str]) -> bool:
    if _VISITOR.search(source.code, start, end):
        return True
    return any(
        m[0].split(".")[0].strip("?!") in visitors for m in _PATH.finditer(source.bare, start, end)
    )


def _is_used(source: Source, start: int) -> bool:
    """Does the code do something with the answer? `await logView(id, user.id);` checks nothing."""
    name = _PATH.match(source.bare, start)
    if name and _CHECKS_OWNER.search(name[0]):
        return True  # assertOwner(id, user.id) throws by itself
    before = source.bare[max(0, start - 100) : start].rstrip().removesuffix("await").rstrip()
    return before[-1:] not in ("", ";", "{", "}", ")")


def _compares_visitor(source: Source, piece: Piece, visitors: set[str]) -> bool:
    """Is something compared with the visitor's own id: note.userId !== req.user.id?"""
    for match in _COMPARES.finditer(source.bare, piece.start, piece.end):
        first = max(match.start() - 200, piece.start)
        first = max(source.bare.rfind("\n", first, match.start()) + 1, first)
        last = source.statement_end(match.end(), 120)
        for path in _PATH.finditer(source.bare, first, last):
            is_visitor = _VISITOR.match(path[0]) or path[0].split(".")[0].strip("?!") in visitors
            # { isMine: order.userId === user.id } only tells, it refuses nobody
            tells = _PROPERTY.search(source.bare, first, match.start())
            if is_visitor and not tells and _ABOUT_WHO.match(source.bare, path.start()):
                return True
    return False


def _nobodys(repo: Repo, path: str, table: str) -> bool:
    """Does the Drizzle table have no column for an owner? Then its rows belong to nobody."""
    place = None if _PEOPLE.search(table) else find_declaration(repo, path, table)
    if not place:
        return False
    code = parse(repo.files[place[0]]).code[place[1].start : place[1].end]
    columns = [name for name in _COLUMN.findall(code) if name != "id"]
    return "Table(" in code and not any(map(_OWNED.search, columns))


def risky_calls(
    repo: Repo,
    path: str,
    piece: Piece,
    routes: tuple[Route, ...],
    is_risky: Callable[[Query, Request], bool],
    is_tied: Callable[[Source, Piece, Request, list[Query]], bool],
) -> list[Query]:
    """The calls that pick a row by an id from the request, if nothing asks whose row it is."""
    source = parse(repo.files[path])
    request = Request(source, piece.start, piece.end)
    visitors = _visitors(request)
    calls = queries(source, piece.start, piece.end) + sql_queries(source, piece.start, piece.end)
    risky = [q for q in calls if is_risky(q, request) and not _nobodys(repo, path, q.table)]
    risky = [q for q in risky if not owners_of(repo).asked(path, piece, q, calls)]
    for call in helper_calls(repo, path, piece.start, piece.end):
        query = _risky_helper(repo, call, request, is_risky, is_tied)
        asked = any(request.has(start) for start, _ in call.arguments.values())
        told = any(_names_visitor(source, *a, visitors) for a in call.arguments.values())
        if asked and told and _is_used(source, call.start):
            return []  # storage.getNote(id, userId)
        if query:
            risky.append(query._replace(start=call.start, in_helper=True))
    checked = all(any(_guards_owner(repo, guard) for guard in route.guards) for route in routes)
    if not risky or checked or is_tied(source, piece, request, calls):
        return []
    return [] if _compares_visitor(source, piece, visitors) else risky


def _guards_owner(repo: Repo, guard: tuple[str, int, int]) -> bool:
    path, start, end = guard
    name = _PATH.match(parse(repo.files[path]).bare, start, end)
    return bool(name and _CHECKS_OWNER.search(name[0]))


def _risky_helper(
    repo: Repo,
    call: HelperCall,
    request: Request,
    is_risky: Callable[[Query, Request], bool],
    is_tied: Callable[[Source, Piece, Request, list[Query]], bool],
) -> Query | None:
    """The database call in the helper that uses an id from the request, if any."""
    given = [name for name, (start, _) in call.arguments.items() if request.has(start)]
    if not given:
        return None
    source, piece = parse(repo.files[call.path]), call.piece
    inside = Request(source, piece.start, piece.end, given=given)
    calls = queries(source, piece.start, piece.end) + sql_queries(source, piece.start, piece.end)
    risky = [q for q in calls if is_risky(q, inside) and not _nobodys(repo, call.path, q.table)]
    return risky[0] if risky and not is_tied(source, piece, inside, calls) else None
