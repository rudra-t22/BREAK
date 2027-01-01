"""Threat 1: admin pages, admin routes and admin server actions that anyone can open.

A page is protected by a check in the page itself, in a layout above it, or in a middleware
that runs for its address. A layout does nothing for route handlers. A server action needs its
own check: it can be called without opening the page.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from breaksec.checks.auth import _browser_pages
from breaksec.checks.auth._app_kind import ROUTE, Kind, app_of, is_admin_path, is_staff_area
from breaksec.checks.auth._routes import Route, Routes, routes_of
from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import INLINE_ACTION, Source, default_export, is_code, parse
from breaksec.checks.auth._t01_middleware import maybe_checked, middleware_level
from breaksec.checks.auth._t01_seen import Place, maybe_fine
from breaksec.models import Finding, Label, Repo

_MAX_WARNINGS = 10
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_RENAMED = re.compile(r"\b(\w{1,80}) as (GET|POST|PUT|PATCH|DELETE)\b")  # export { a as GET }
_ONLY_REDIRECTS = re.compile(
    r"\{\s*+(?:return\s++)?(?:permanentR|r)edirect\([^()]*+\);?\s*+\}\s*+;?\s*+$"
)

# What we saw -> (the rule, the message)
_RESULTS = {
    Level.NONE: (
        "breaksec.t01.admin-without-check",
        "Anyone can use this admin {kind}: BREAK found no check of who is asking on the server. A "
        "check in the browser only hides things, and a layout or middleware doesn't protect "
        "server actions.",
    ),
    Level.UNCLEAR: (
        "breaksec.t01.admin-check-unclear",
        "Something looks like a check for this admin {kind}, but BREAK could not work out whether "
        "it keeps others out: a cookie or password whose value is not checked here, a check that "
        "comes too late, runs only sometimes or doesn't stop the code, a function whose code "
        "BREAK can't find, or a "
        "middleware with a matcher that BREAK can't read.",
    ),
    Level.SIGNED_IN: (
        "breaksec.t01.admin-only-signed-in",
        "This admin {kind} only checks that somebody is signed in, not that they are an admin. If "
        "people can sign up, any of them can use it.",
    ),
    Level.FAKEABLE: (
        "breaksec.t01.admin-check-can-be-faked",
        "The check for this admin {kind} believes something that visitors can change themselves: a "
        "plain cookie, a header, the address, the request body, localStorage or Supabase's "
        "user_metadata. Anyone can claim to be an admin.",
    ),
}
_NO_CHECK_IN_START = (
    "Anyone can call this admin {kind}, also without opening the page: BREAK found no check of "
    "who is asking in it or in its middleware. A check in the route's beforeLoad only decides "
    "who sees the page."
)
_NO_CHECK_IN_ROUTE = (
    "Anyone can call this admin {kind}: BREAK found no check of who is asking in its handler, its "
    "middleware or its router. Hiding the page or the button in the browser doesn't stop anyone."
)
_STAFF_RULE = "breaksec.t01.staff-area-without-check"
_STAFF_MESSAGE = (
    "The address of this {kind} says that it is for your staff, and your code knows that role, but "
    "here BREAK found {found}. Check whether other people may use it."
)
# A route that only sends the page itself: res.sendFile("admin.html")
_ONLY_SENDS_PAGE = re.compile(
    r"(?:async\s?)?\(?[\w\s,:.]{0,100}\)?\s?=>\s?\{?\s*(?:return\s)?\w{1,20}\.(?:sendFile|redirect)\([^;{}]*\)?;?\s*\}?\s*"
)
_GUIDANCE = (
    "On the server, get the signed-in user from a verified session, look up their role in your "
    "database (or Supabase's app_metadata), and stop with redirect, notFound() or status 403 if "
    "they are not an admin. Do this in every admin page, route and server action."
)


def _targets(path: str, source: Source) -> Iterator[tuple[str, list[tuple[int, int]]]]:
    """What needs a check: (its kind, the places where its own check could be)."""
    route = ROUTE.match(path)
    file = PurePosixPath(path).stem  # page.test.tsx is not a page
    for match in INLINE_ACTION.finditer(source.code):
        yield "server action", [(match.start(), source.pairs.get(match.start(2), match.end()))]
    renamed = dict(_RENAMED.findall(source.bare))
    for piece in source.pieces:
        name = renamed.get(piece.name, piece.name)
        is_function = piece.exported and "(" in source.bare[piece.start : piece.end]
        if source.is_server_actions and is_function and piece.name:
            yield "server action", [(piece.start, piece.end)]
        elif route and route[2] == "app" and file == "route" and name in _METHODS:
            yield "route", [(piece.start, piece.end)]
    if route and (file == "page" if route[2] == "app" else not file.startswith("_")):
        places = default_export(source)
        # The pages/ folder has its server code in a separate function.
        server = source.by_name.get("getServerSideProps")
        if places and not _ONLY_REDIRECTS.search(source.bare[slice(*places[0])]):
            is_api = route[2] == "pages" and route[3].startswith("api/")
            places += [(server.start, server.end)] if server else []
            yield "route" if is_api else "page", places


def _staff_finding(level: Level, kind: str, path: str, line: int) -> list[Finding]:
    """The word in the address is a weaker sign than "admin", so this asks the owner to check."""
    if level not in (Level.NONE, Level.SIGNED_IN):
        return []
    found = "no check of who is asking" if level is Level.NONE else "only a check for a login"
    message = _STAFF_MESSAGE.format(kind=kind, found=found)
    cwe, owasp = "CWE-862: Missing Authorization", "API5:2023 Broken Function Level Authorization"
    label = Label.MANUAL_CHECK
    return [Finding(_STAFF_RULE, path, line, message, _GUIDANCE, label, cwe, owasp)]


def _finding(rule: str, path: str, line: int, message: str, seen: str) -> Finding:
    """`seen`: what may make this a false alarm. Then a person has to look."""
    cwe, owasp = "CWE-862: Missing Authorization", "API5:2023 Broken Function Level Authorization"
    label = Label.MANUAL_CHECK if seen else Label.DETECT_ONLY
    return Finding(rule, path, line, message + seen, _GUIDANCE, label, cwe, owasp)


def _seen(repo: Repo, level: Level, places: list[Place], is_page: bool = False) -> str:
    return "" if level is Level.FAKEABLE else maybe_fine(repo, places, is_page)


def _layouts(access: Access, path: str) -> list[Place]:
    """The layouts above a page in app/."""
    found = []
    for folder in list(PurePosixPath(path).parents)[:30]:
        for layout in (str(folder / f"layout.{ending}") for ending in ("tsx", "jsx", "js")):
            source = parse(access.repo.files.get(layout, ""))
            if not source.is_client:
                found += [(layout, *place) for place in default_export(source)]
        if folder.name == "app":
            break
    return found


def _check_file(access: Access, path: str) -> Iterator[Finding]:
    source = parse(access.repo.files[path])
    route = ROUTE.match(path)
    for kind, places in _targets(path, source):
        level = max(access.level(path, start, end) for start, end in places)
        # In a "use client" page, a check only hides things: the visitor controls the browser.
        if source.is_client and level is not Level.FAKEABLE:
            level = Level.NONE
        if kind != "server action":
            level = max(level, middleware_level(access, route[1], route[3]))
        layouts = _layouts(access, path) if kind == "page" and route[2] == "app" else []
        level = max([level, *(access.level(*place) for place in layouts)])
        line = source.line(places[0][0])
        if not is_admin_path(path):
            # /staff itself, open to everyone, usually shows the team
            shows_team = kind == "page" and level is Level.NONE and route[3].count("/") < 2
            yield from [] if shows_team else _staff_finding(level, kind, path, line)
        elif level in _RESULTS:
            rule, message = _RESULTS[level]
            inside = [] if source.is_client else [(path, *place) for place in places]
            seen = _seen(access.repo, level, inside + layouts, kind == "page")
            if not seen and kind != "server action" and level is not Level.FAKEABLE:
                seen = maybe_checked(access, route[1], route[3])
            yield _finding(rule, path, line, message.format(kind=kind), seen)


def _check_server_code(access: Access, path: str, start: int, end: int) -> Finding | None:
    """A server function or server route of TanStack Start. Its middleware counts as a check."""
    level = access.level(path, start, end)
    if level not in _RESULTS:
        return None
    rule, message = _RESULTS[level]
    if level is Level.NONE:
        message = _NO_CHECK_IN_START
    line = parse(access.repo.files[path]).line(start)
    message = message.format(kind="server function or route")
    return _finding(rule, path, line, message, _seen(access.repo, level, [(path, start, end)]))


def _check_route(routes: Routes, route: Route) -> Finding | None:
    """A route of Express, Hono or Fastify."""
    files = routes.repo.files
    for path, handler in route.handlers:
        if _ONLY_SENDS_PAGE.fullmatch(parse(files[path]).bare[handler.start : handler.end]):
            return None
    inside = [routes.access.level(path, p.start, p.end) for path, p in route.handlers]
    level = max(inside + [routes.guard_level(route)])
    if level not in _RESULTS or not route.handlers:  # we can't judge a handler we can't find
        return None
    if not route.is_admin:
        line = parse(files[route.path]).line(route.start)
        return next(iter(_staff_finding(level, "route", route.path, line)), None)
    rule, message = _RESULTS[level]
    message = _NO_CHECK_IN_ROUTE if level is Level.NONE else message
    line = parse(files[route.path]).line(route.start)
    places = [(path, p.start, p.end) for path, p in route.handlers] + list(route.guards)
    seen = _seen(routes.repo, level, places)
    return _finding(rule, route.path, line, message.format(kind="route"), seen)


def not_checked(repo: Repo) -> list[str]:
    """Warnings about routes of Express, Hono or Fastify that BREAK can't follow."""
    lost = routes_of(repo).not_followed()
    warnings = [
        f"ONLY PARTLY CHECKED: {count} route(s) in {path}: BREAK can't work out their address or "
        "find their code, or there are too many routes. Check yourself who may use them"
        for path, count in list(lost.items())[:_MAX_WARNINGS]
    ]
    if len(lost) > _MAX_WARNINGS:
        warnings.append(
            f"ONLY PARTLY CHECKED: {len(lost) - _MAX_WARNINGS} more file(s) with such routes"
        )
    return warnings


def _is_target(repo: Repo, path: str) -> bool:
    route = ROUTE.match(path)
    return is_admin_path(path) or bool(route and is_staff_area(repo, route[3]))


def check(repo: Repo) -> list[Finding]:
    routes = routes_of(repo)
    access = routes.access
    kinds = {path: app_of(repo, path)[1] for path in repo.files if is_code(path)}
    paths = [path for path in kinds if kinds[path] is Kind.OTHER and _is_target(repo, path)]
    findings = [finding for path in paths for finding in _check_file(access, path)]
    server_code = _browser_pages.admin_server_code(repo)
    findings += filter(None, (_check_server_code(access, *place) for place in server_code))
    findings += filter(
        None,
        (
            _check_route(routes, route)
            for route in routes.all
            if (route.is_admin or route.for_staff) and not route.in_start
        ),
    )
    # A router that is mounted twice gives the same route twice: report it once.
    return list(dict.fromkeys(findings)) + _browser_pages.check_pages(repo)
