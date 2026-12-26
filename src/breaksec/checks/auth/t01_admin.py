"""Threat 1: admin pages, admin routes and admin server actions that anyone can open.

A page is protected by a check in the page itself, in a layout above it, or in a middleware
that runs for its address. A layout does nothing for route handlers. A server action needs its
own check: it can be called without opening the page.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import INLINE_ACTION, Source, is_code, parse
from breaksec.checks.auth._t01_middleware import WAY_IN, middleware_level
from breaksec.models import Finding, Label, Repo

_ADMIN_FOLDER = re.compile(
    r"(?i)(?:^|/)\(?(?:[a-z]+[-_])?(?:admin|administrator|superadmin|backoffice|back-office)"
    r"(?:[-_][a-z]+)?\)?(?=/|\.\w+$)"
)
# <project>/app/... or <project>/src/app/..., and the same for pages/.
_ROUTE = re.compile(r"^((?:[^/]+/)*?)(?:src/)?(app|pages)/(.+)$")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_RENAMED = re.compile(r"\b(\w{1,80}) as (GET|POST|PUT|PATCH|DELETE)\b")  # export { a as GET }
_DEFAULT_NAME = re.compile(r"export\s+default\s+(?:\w+\()*(\w+)\)*\s*;?\s*$")
_ONLY_REDIRECTS = re.compile(
    r"\{\s*(?:return\s+)?(?:permanentR|r)edirect\([^()]*\);?\s*\}\s*;?\s*$"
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
        "it keeps others out: a cookie or password whose value is not checked here, or a "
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
_GUIDANCE = (
    "On the server, get the signed-in user from a verified session, look up their role in your "
    "database (or Supabase's app_metadata), and stop with redirect, notFound() or status 403 if "
    "they are not an admin. Do this in every admin page, route and server action."
)


def is_admin_path(path: str) -> bool:
    route = _ROUTE.match(path)
    inside = route[3] if route else path
    return bool(_ADMIN_FOLDER.search(inside)) and not WAY_IN.search(inside)


def _default_export(source: Source) -> list[tuple[int, int]]:
    """Where `export default function A` is, or `export default A` and the A it means."""
    for piece in source.pieces:
        if piece.default:
            name = _DEFAULT_NAME.search(source.bare[piece.start : piece.end])
            named = source.by_name.get(name[1]) if name and not piece.name else None
            return [(p.start, p.end) for p in (named, piece) if p]
    return []


def _targets(path: str, source: Source) -> Iterator[tuple[str, list[tuple[int, int]]]]:
    """What needs a check: (its kind, the places where its own check could be)."""
    route = _ROUTE.match(path)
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
        places = _default_export(source)
        # The pages/ folder has its server code in a separate function.
        server = source.by_name.get("getServerSideProps")
        if places and not _ONLY_REDIRECTS.search(source.bare[slice(*places[0])]):
            is_api = route[2] == "pages" and route[3].startswith("api/")
            places += [(server.start, server.end)] if server else []
            yield "route" if is_api else "page", places


def _layout_level(access: Access, path: str) -> Level:
    """The strictest check in the layouts above a page in app/."""
    found = Level.NONE
    for folder in list(PurePosixPath(path).parents)[:30]:
        for ending in (".tsx", ".jsx", ".js"):
            layout = str(folder / f"layout{ending}")
            if layout in access.repo.files:
                source = parse(access.repo.files[layout])
                if not source.is_client:
                    levels = [access.level(layout, *place) for place in _default_export(source)]
                    found = max(found, *levels)
        if folder.name == "app":
            break
    return found


def _check_file(access: Access, path: str) -> Iterator[Finding]:
    source = parse(access.repo.files[path])
    route = _ROUTE.match(path)
    for kind, places in _targets(path, source):
        level = max(access.level(path, start, end) for start, end in places)
        # In a "use client" page, a check only hides things: the visitor controls the browser.
        if source.is_client and level is not Level.FAKEABLE:
            level = Level.NONE
        if kind != "server action":
            level = max(level, middleware_level(access, route[1], route[3]))
        if kind == "page" and route[2] == "app":
            level = max(level, _layout_level(access, path))
        if level in _RESULTS:
            rule, message = _RESULTS[level]
            line = source.line(places[0][0])
            cwe = "CWE-862: Missing Authorization"
            owasp = "API5:2023 Broken Function Level Authorization"
            message = message.format(kind=kind)
            yield Finding(rule, path, line, message, _GUIDANCE, Label.DETECT_ONLY, cwe, owasp)


def check(repo: Repo) -> list[Finding]:
    access = Access(repo)
    paths = [path for path in repo.files if is_code(path) and is_admin_path(path)]
    return [finding for path in paths for finding in _check_file(access, path)]
