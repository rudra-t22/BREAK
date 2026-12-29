"""Threat 2: changing the id in a request shows or changes somebody else's data (IDOR).

Reports a database call that picks a row by an id from the request, in a function where
nothing connects that row to the signed-in user. Who may see what is a business rule that
code can't tell us, so this is a hint for a person ("manual-check").

Quiet on purpose: public tables such as products, browser code (there only the database's
own rules can help), and everything below /admin (threat 1).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import pairwise

from breaksec.checks.auth._app_kind import (
    ROUTE,
    Kind,
    app_of,
    is_admin_file,
    is_staff_area,
    runs_in_browser,
)
from breaksec.checks.auth._browser_pages import _shown
from breaksec.checks.auth._policies import Who, rules_for
from breaksec.checks.auth._routes import Routes, routes_of
from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import (
    Piece,
    Source,
    bound_names,
    imported_file,
    is_code,
    parse,
)
from breaksec.checks.auth._t01_request import Request
from breaksec.checks.auth._t02_catalogue import Catalogue
from breaksec.checks.auth._t02_database import PUBLIC, Query, queries
from breaksec.checks.auth._t02_routes import risky_calls
from breaksec.checks.auth.t14_private_tables import private_and_open
from breaksec.models import Finding, Label, Repo

_ID = re.compile(r"(?:^|_)(?:id|uuid)$|[a-z]Id$")
# Hard to guess, or not an id of a private object.
_NOT_AN_ID = re.compile(r"(?i)share|public|session|token|slug|stripe|external|checkout|categor")
_OWNER = re.compile(
    r"(?i)^(?:\w*_)?(?:user|owner|author|customer|org|organi[sz]ation|team|tenant|workspace|member"
    r"|account|profile|creator|created_?by|seller|buyer|client|company)"
)
# assertOwner(order, user), canEdit(...), a webhook with a checked signature
# But getOwner(req) only loads the visitor.
_HELPER = re.compile(
    r"\b(?!get(?:Current)?Owner\w{0,10}\((?:req|ctx|c\b|\)))\w{0,40}(?:[oO]wner|[oO]wns|[oO]wned|[aA]ccess|[aA]uthoriz|[pP]ermission|[bB]elongs)\w{0,40}\s?\("
    r"|\bcan[A-Z]\w{0,40}\s?\(|\bconstructEvent(?:Async)?\("
)
# order.userId !== user.id, or session.user.id === params.id
_COMPARES_VISITOR = re.compile(
    r"(?<![\w.])((?i:user|session|auth|me|viewer|profile|account|member|customer)\w{0,20})"
    r"(?:[?!]?\.\w{1,40}){0,4}(?:(?<=[iI]d)|(?<=email))(?=!?(?:\s*[!=]==|\s*[;)&|\n]))"
)
# These can have a price too, but they belong to somebody.
_SOMEBODYS = re.compile(r"(?i)order|invoice|booking|reservation|payment|purchase|cart|quote|subscr")
# A page such as /u/:id shows these to everyone.
_SHOWN = re.compile(
    r"(?i)^(?:uuid|id|(?:display_?|user_?|nick_?)?name|handle|title|slug|bio"
    r"|(?:avatar|image|photo|picture|logo)(?:_?url)?|created_?at)$"
)
_PRIVATE_PEOPLE = re.compile(r"(?i)patient|student|client|customer|employee|contact|lead")
_PRICE = re.compile(r"(?i)^\w{0,40}price(?:_?\w{1,10})?$")
_STARTS_PAYMENT = re.compile(r"\b(?:checkout\.sessions|paymentIntents)\.create\(")
# message.authorId === user.id ? "You" : "Support" only chooses a word to show
_ONLY_A_WORD = re.compile(r"[^?;\n]{0,80}\?\s*[\"'`][^\"'`\n]{0,80}[\"'`]\s*:\s*[\"'`]")
_CALLS = re.compile(r"\s*(?:\(\s*)?await\s+(\w{1,80})\s?\(")
_FIRST_NAME = re.compile(r"\s*(\w{1,80})")
_TWO_SIDES = re.compile(r"(?<![\w.?!])([\w.?!]{1,120}?)!?\s?[!=]==?\s?([\w.?!]{1,120})")
_ENDS_WITH_ID = re.compile(r"(?:[iI]d|uid|email|sub)!?$")
# pages/api has one function for all methods: case "PUT": ... or if (req.method === "PUT") { ... }
_METHOD_CASE = re.compile(r"\bcase\s?[\"'](?:GET|POST|PUT|PATCH|DELETE)[\"']\s?:|\bdefault\s?:")
_METHOD_IF = re.compile(r"\bif\s?\([\w.]{1,20}\.method\s?===?\s?[\"'][A-Z]{3,6}[\"']\)\s?(\{)")
_LOADED_INTO = re.compile(r"\b(?:const|let)\s+([\w\s{}\[\]:,]{1,80}?)\s*=\s*await\s+$")
# In the address of a route, not in the name of the project around app/ or pages/.
_WEBHOOK = re.compile(r"(?i)webhook(?!.*/(?:app|pages)/)")
_SKIPS_RLS = re.compile(r"(?i)service_?(?:role|key)|supabase_?admin|admin_?client|SUPABASE_SECRET")
# A policy asks who is signed in: itself, or through a helper such as is_team_member(team_id).
_ASKS_WHO = re.compile(
    r"(?i)\bauth\.(?:uid|jwt)\(\)"
    r"|\b(?:(?:is|has)_\w{0,40}(?:member|owner|admin|role|access|permission)|can_)\w{0,40}\s?\("
)
_POLICY = re.compile(r"(?is)\bcreate\s+policy\b.{0,300}?\son\s+(?:\"?public\"?\.)?\"?(\w+)")

_GUIDANCE = (
    "Check who may use this object. If it belongs to a user, take the user from the session "
    "(never from the request) and add them to the query, such as "
    '.eq("user_id", user.id) or where: { id, userId: user.id }. With Supabase, also check '
    "that the table has a row-level security policy that uses auth.uid(). You can ignore "
    "this if everyone may see or change the object."
)
_MESSAGE = (
    "This {} an object by an id from the request, and BREAK saw nothing that checks whose object "
    "it is. If ids can be guessed or leak, one user could reach another's data. With Supabase, "
    "row-level security may already prevent this, unless this code uses the secret key."
)
_ROUTE_MESSAGE = (
    "This route {} an object by an id from the request, and BREAK saw nothing that checks whose "
    "object it is. If ids can be guessed or leak, one user could reach another's data."
)
_BROWSER_MESSAGE = (
    "This browser code {} a row of {} by an id from the address. Only the database can refuse "
    "other people's ids, and {}."
)
_URL_HOOK = re.compile(r"(?:\w{1,40}\.)?useParams\b")  # React Router's, or Route.useParams()


def _tied_by_helper(
    access: Access, path: str, piece: Piece, request: Request, calls: list[Query], skip: list
) -> bool:
    """The same for `const baker = await currentBaker()`: a visitor with an unusual name.

    BREAK reads the helper. If it looks for a login, `baker` is the visitor.
    """
    source = request.source
    visitors = set()
    for target, at in request.assigned:
        called = _CALLS.match(source.bare, at)
        if called and access.helper(path, piece.start, called[1], 0) >= Level.UNCLEAR:
            visitors.update(bound_names(target))
    if not visitors:
        return False

    def is_visitor(position: int) -> bool:
        name = _FIRST_NAME.match(source.bare, position)
        return bool(name) and name[1] in visitors

    for query in calls:
        for column, value in query.filters:
            # The visitor's own row, `id: baker.id`, says nothing about the other rows.
            other = column != "id" and not any(a <= query.start < b for a, b in skip)
            if other and is_visitor(value):
                return True
    for match in _TWO_SIDES.finditer(source.bare, piece.start, piece.end):
        if any(a <= match.start() < b for a, b in skip) or match[1] == match[2]:
            continue
        sides = [is_visitor(match.start(1)), is_visitor(match.start(2))]
        ids = _ENDS_WITH_ID.search(match[1]) or _ENDS_WITH_ID.search(match[2])
        if ids and any(sides) and not _ONLY_A_WORD.match(source.code, match.end()):
            other = match.start(1) if sides[1] else match.start(2)
            if not request.has(other):
                return True
    return False


def _other_methods(source: Source, piece: Piece, position: int) -> list[tuple[int, int]]:
    """The parts that don't run together with this position: a check for DELETE says nothing
    about PUT."""
    cases = [m.start() for m in _METHOD_CASE.finditer(source.code, piece.start, piece.end)]
    parts = [*pairwise([*cases, piece.end])]
    for match in _METHOD_IF.finditer(source.code, piece.start, piece.end):
        parts.append((match.start(1), source.pairs.get(match.start(1), match.end())))
    if not any(start <= position < end for start, end in parts):
        return []
    return [part for part in parts if not part[0] <= position < part[1]]


def _tied_to_visitor(
    source: Source,
    piece: Piece,
    request: Request,
    calls: list[Query],
    skip: list[tuple[int, int]] = (),
) -> bool:
    """Is any row in this function connected to a person who is not named by the request?"""

    def counts(position: int) -> bool:
        return not any(start <= position < end for start, end in skip)

    helpers = _HELPER.finditer(source.bare, piece.start, piece.end)
    if any(counts(match.start()) for match in helpers):
        return True
    filters = [found for query in calls if counts(query.start) for found in query.filters]
    if any(_OWNER.match(column) and not request.has(value) for column, value in filters):
        return True
    for match in _COMPARES_VISITOR.finditer(source.code, piece.start, piece.end):
        near = source.code[max(match.start() - 8, 0) : match.end() + 8]
        if _ONLY_A_WORD.match(source.code, match.end()) or not counts(match.start()):
            continue
        if "==" in near and match[1] not in request.names:
            return True
    return False


def _is_for_sale(source: Source, piece: Piece, query: Query) -> bool:
    """Does the code use the price of the row that it loads? Then anyone may see that row.

    const { data: room } = await supabase.from("rooms")...; total = room.nightly_rate * nights
    """
    if query.writes:
        return False
    if _STARTS_PAYMENT.search(source.bare, query.start, piece.end):
        return True  # whoever pays for somebody else's order harms nobody
    if _SOMEBODYS.search(query.table):
        return False
    before = source.code[max(piece.start, query.start - 200) : query.start]
    names = _LOADED_INTO.search(before)
    return any(
        re.compile(
            rf"\b{re.escape(name)}(?:\[0\])?[?!]?\.(?!purchase)\w{{0,30}}(?:[pP]rice|[cC]ost|(?:[hH]ourly|[dD]aily|[nN]ightly|[wW]eekly|[mM]onthly|[rR]oom)_?[rR]ate(?![a-z]))"
        ).search(source.code, query.start, piece.end)
        for name in (bound_names(names[1]) if names else ())
    )


def _reads_public_columns(query: Query) -> bool:
    """`select name, avatar` shows nothing private; `select price` is about something for sale."""
    words = [
        re.match(r"\s*(?:\w+\.)?\"?(\w+)\"?\s*(?:\bas\b.*)?$", c, re.I | re.S)
        for c in query.columns.split(",")
    ]
    if not query.columns or not all(words):
        return False
    names = [word[1] for word in words]
    if any(map(_PRICE.match, names)) and not _SOMEBODYS.search(query.table):
        return True
    private = _SOMEBODYS.search(query.table) or _PRIVATE_PEOPLE.search(query.table)
    return not private and all(map(_SHOWN.match, names))


def _is_risky(query: Query, request: Request) -> bool:
    ids = [
        request.has(value)
        for column, value in query.filters
        if _ID.search(column) and not _NOT_AN_ID.search(column)
    ]
    if not query.writes and _reads_public_columns(query):
        return False
    # { id: itemId, cartId: cart.id } only finds items in the visitor's own cart.
    return bool(ids) and all(ids) and (query.writes or not PUBLIC.search(query.table))


def _tables_with_policies(repo: Repo) -> set[str]:
    """Tables with a database rule about the signed-in user, in the repo's SQL files."""
    sql = [text for path, text in repo.files.items() if path.lower().endswith(".sql")]
    rules = [rule for text in sql for rule in text.split(";") if _ASKS_WHO.search(rule)]
    return {match[1].lower() for match in map(_POLICY.search, rules) if match}


def _skips_rls(repo: Repo, path: str, source: Source) -> bool:
    """Does this file, or one it imports, use Supabase's secret key, which ignores RLS?"""
    origins = {origin for _, origin in source.imports.values()}
    files = [path, *(imported_file(repo, path, origin) for origin in origins)]
    return any(file and _SKIPS_RLS.search(parse(repo.files[file]).code) for file in files)


def _check_file(
    routes: Routes, catalogue: Catalogue, path: str, protected: set[str]
) -> Iterator[Finding]:
    access = routes.access
    source = parse(access.repo.files[path])
    found: list[Query] = []
    kind = app_of(access.repo, path)[1]
    for piece, handles in routes.pieces(path) if not source.is_client else ():
        if handles:
            continue
        if runs_in_browser(kind, path, source.bare[piece.start : piece.end]):
            continue
        calls = queries(source, piece.start, piece.end)
        request = Request(source, piece.start, piece.end) if calls else None
        risky = [query for query in calls if _is_risky(query, request)]
        risky = [query for query in risky if not _is_for_sale(source, piece, query)]
        kept = []
        for query in risky:
            skip = _other_methods(source, piece, query.start)
            if not _tied_to_visitor(source, piece, request, calls, skip):
                if not _tied_by_helper(access, path, piece, request, calls, skip):
                    kept.append(query)
        risky = kept
        if risky and access.level(path, piece.start, piece.end) is not Level.ADMIN:
            found += risky
    found = [q for q in found if q.writes or not catalogue.has(path, q, _skips_rls)]
    if found and not _skips_rls(access.repo, path, source):  # the database can check the owner
        found = [q for q in found if not (q.supabase and q.table.lower() in protected)]
    for query in found:
        message = _MESSAGE.format("changes or deletes" if query.writes else "loads")
        yield _finding(path, _line_of_call(source, query), message)


def _line_of_call(source: Source, query: Query) -> int:
    """In a server function with `await supabaseAdmin` + new line + `.from(...)`, the second one."""
    handler = source.bare.rfind("createServerFn", 0, query.start) >= 0 and query.supabase
    start = source.code.find(".from(", query.start) if handler else -1
    return source.line(max(start, query.start))


def _check_routes(
    routes: Routes, catalogue: Catalogue, path: str, protected: set[str]
) -> Iterator[Finding]:
    """The same for the handlers of Express, Hono, Fastify and TanStack Start in this file."""
    source = parse(routes.repo.files[path])
    for piece, handles in routes.pieces(path):
        # Threat 1 looks at the admin routes. Another company's server calls the webhooks.
        handles = tuple(
            r for r in handles if not (r.is_admin or r.for_staff or "webhook" in r.url.lower())
        )
        if not handles:
            continue
        level = min(map(routes.guard_level, handles))
        if max(level, routes.access.level(path, piece.start, piece.end)) is Level.ADMIN:
            continue
        found = risky_calls(routes.repo, path, piece, handles, _is_risky, _tied_to_visitor)
        found = [query for query in found if not _is_for_sale(source, piece, query)]
        found = [q for q in found if q.writes or not catalogue.has(path, q, _skips_rls)]
        if any(q.supabase and q.table.lower() in protected for q in found):
            if not _skips_rls(routes.repo, path, source):  # the database can check the owner
                found = [q for q in found if not (q.supabase and q.table.lower() in protected)]
        lines = {}  # a route that calls two helpers is still one mistake
        for query in sorted(found, key=lambda query: not query.writes):
            at_route = query.in_helper and handles[0].path == path
            # Threat 6 reports storage.markPaid(id) at the call, and then speaks for both.
            pays = re.compile(r"[\w.]{0,80}(?i:paid|payment)").match(source.bare, query.start)
            at = handles[0].start if at_route and not pays else query.start
            lines.setdefault(source.line(at), query)
        for line, query in lines.items():
            message = _ROUTE_MESSAGE.format("changes or deletes" if query.writes else "loads")
            yield _finding(path, line, message)


def _check_browser(
    repo: Repo, catalogue: Catalogue, app: tuple[str, Kind], paths: list[str]
) -> Iterator[Finding]:
    """In the browser no check in the code helps, so ask the SQL files who may use the table."""
    rules, told = rules_for(repo, app[0]), False
    for path in paths:
        source = parse(repo.files[path])
        for piece in source.pieces:
            if not runs_in_browser(app[1], path, source.bare[piece.start : piece.end]):
                continue
            calls = [q for q in queries(source, piece.start, piece.end) if q.supabase]
            request = Request(source, piece.start, piece.end) if calls else None
            for target, at in request.assigned if request else ():
                if _URL_HOOK.match(source.code, at):
                    request.names.update(bound_names(target))
            for query in calls:
                who = rules.who(query.table, query.method)
                unknown = who is Who.UNKNOWN and not told  # say it once, not for every table
                if not (unknown or who is Who.OPEN) or not _is_risky(query, request):
                    continue
                table = rules.db.schemas.get("public", {}).get(query.table)
                if table and not query.writes and private_and_open(query.table, table):
                    continue
                if _is_for_sale(source, piece, query):
                    continue
                if not query.writes and catalogue.has(path, query, _skips_rls):
                    continue
                if unknown and _tied_to_visitor(source, piece, request, calls):
                    continue
                told = told or unknown
                verb = "changes or deletes" if query.writes else "loads"
                why = "this repo's SQL files let everyone in"
                if unknown:
                    why = "BREAK found no SQL file with the rules for this table"
                message = _BROWSER_MESSAGE.format(verb, _shown(query.table), why)
                yield _finding(path, source.line(query.start), message)


def _finding(path: str, line: int, message: str) -> Finding:
    cwe = "CWE-639: Authorization Bypass Through User-Controlled Key"
    owasp = "API1:2023 Broken Object Level Authorization"
    rule = "breaksec.t02.object-by-request-id"
    return Finding(rule, path, line, message, _GUIDANCE, Label.MANUAL_CHECK, cwe, owasp)


def check(repo: Repo) -> list[Finding]:
    routes, protected = routes_of(repo), _tables_with_policies(repo)
    catalogue = Catalogue(routes)
    paths = [path for path in repo.files if is_code(path)]
    paths = [path for path in paths if not is_admin_file(path, app_of(repo, path)[1])]
    routed = {path: ROUTE.match(path) for path in paths}
    paths = [p for p in paths if not (routed[p] and is_staff_area(repo, routed[p][3]))]
    # A webhook is called by another company's server, so there is no signed-in visitor.
    paths = [path for path in paths if not _WEBHOOK.search(path)]
    findings = []
    in_browser: dict[tuple[str, Kind], list[str]] = {}
    for path in paths:
        findings += _check_routes(routes, catalogue, path, protected)
        app = app_of(repo, path)
        if app[1] is not Kind.BROWSER:
            findings += _check_file(routes, catalogue, path, protected)
        if app[1] is not Kind.OTHER:
            in_browser.setdefault(app, []).append(path)
    for app, files in in_browser.items():
        findings += _check_browser(repo, catalogue, app, files)
    return list(dict.fromkeys(findings))
