"""Threat 1: admin pages, admin routes and admin server actions that anyone can open.

A page is protected by a check in the page itself, in a layout above it, or in a middleware
(called "proxy" since Next.js 16) that runs for its address. A layout does nothing for route
handlers. A server action needs its own check: it can be called without opening the page.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from posixpath import dirname

from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import Piece, Source, is_code, parse
from breaksec.checks.auth._t01_middleware import WAY_IN, middleware_level
from breaksec.models import Finding, Label, Repo

NO_CHECK = "breaksec.t01.admin-without-check"
SIGNED_IN_ONLY = "breaksec.t01.admin-only-signed-in"

_ADMIN = (
    r"\(?(?:[a-z]+[-_])?(?:admin|administrator|superadmin|backoffice|back-office)(?:[-_][a-z]+)?\)?"
)
_ADMIN_FOLDER = re.compile(rf"(?:^|/){_ADMIN}(?=/|\.\w+$)", re.IGNORECASE)
# <project>/app/... or <project>/src/app/..., and the same for pages/.
_ROUTE = re.compile(r"^((?:[^/]+/)*?)(?:src/)?(app|pages)/(.+)$")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_EXPORT_LIST = re.compile(r"^export\s*\{([^{}]{0,1000})\}(?!\s*from)", re.MULTILINE)
_DEFAULT_NAME = re.compile(r"export\s+default\s+(?:\w+\()*(\w+)\)*\s*;?\s*$")
_INLINE_ACTION = re.compile(
    r"\([^()]{0,500}\)\s*(?::[^{}]{0,100})?(?:=>\s*)?(\{)\s*[\"']use server[\"']"
)
_ONLY_REDIRECTS = re.compile(
    r"\{\s*(?:return\s+)?(?:permanentR|r)edirect\([^()]*\);?\s*\}\s*;?\s*$"
)


@dataclass(frozen=True)
class Target:
    """Something that needs a check."""

    kind: str  # "page", "route" or "server action"
    line_at: int
    parts: tuple[tuple[int, int], ...]  # where in the file its own check could be


def is_admin_path(path: str) -> bool:
    route = _ROUTE.match(path)
    inside = route[3] if route else path
    return bool(_ADMIN_FOLDER.search(inside)) and not WAY_IN.search(inside)


def default_export(source: Source) -> list[Piece]:
    """`export default function A`, or the statement `export default A` and A itself."""
    for piece in source.pieces:
        if piece.default:
            name = _DEFAULT_NAME.search(source.bare[piece.start : piece.end])
            named = [p for p in source.pieces if name and not piece.name and p.name == name[1]]
            return [*named, piece]
    return []


def exported(source: Source) -> dict[str, Piece]:
    """Every exported declaration, by the name that other files use."""
    found = {p.name: p for p in source.pieces if p.exported and p.name and not p.default}
    by_name = {p.name: p for p in source.pieces}
    for match in _EXPORT_LIST.finditer(source.bare):
        for part in match[1].split(","):
            words = part.split()
            if words and words[0] in by_name:
                found[words[-1]] = by_name[words[0]]
    return found


def _targets(path: str, source: Source) -> list[Target]:
    route = _ROUTE.match(path)
    file = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]  # page.test.tsx is not a page
    targets = []
    if source.is_server_actions:
        for piece in exported(source).values():
            if "(" in source.bare[piece.start : piece.end]:  # a function, not a type
                span = (piece.start, piece.end)
                targets.append(Target("server action", piece.start, (span,)))
        return targets
    for match in _INLINE_ACTION.finditer(source.code):
        span = (match.start(1), source.pairs.get(match.start(1), match.end()))
        targets.append(Target("server action", match.start(), (span,)))
    if not route:
        return targets
    api = route[2] == "pages" and route[3].startswith("api/")
    if route[2] == "app" and file == "route":
        for name, piece in exported(source).items():
            if name in _METHODS:
                targets.append(Target("route", piece.start, ((piece.start, piece.end),)))
    elif (
        api
        or (route[2] == "app" and file == "page")
        or (route[2] == "pages" and not file.startswith("_"))
    ):
        pieces = default_export(source)
        # The pages/ folder has its server code in a separate function.
        server = [p for p in source.pieces if p.name == "getServerSideProps"]
        spans = tuple((p.start, p.end) for p in pieces + server)
        if pieces and not _ONLY_REDIRECTS.search(source.bare[pieces[0].start : pieces[0].end]):
            targets.append(Target("route" if api else "page", pieces[0].start, spans))
    return targets


def address(inside: str) -> str:
    """The URL of a file in app/ or pages/: "(shop)/admin/page.tsx" -> "/admin"."""
    folders = inside.split("/")
    file = folders.pop().split(".")[0]
    if file not in ("page", "route", "index"):
        folders.append(file)
    return "/" + "/".join(f for f in folders if not f.startswith(("(", "@")))


def _layouts(access: Access, path: str) -> Level:
    """The strictest check in the layouts above a page in app/."""
    found, folder = Level.NONE, dirname(path)
    for _ in range(30):
        for name in ("layout.tsx", "layout.jsx", "layout.js", "layout.ts"):
            layout = f"{folder}/{name}"
            if layout in access.repo.files:
                source = parse(access.repo.files[layout])
                if not source.is_client:
                    for piece in default_export(source):
                        found = max(found, access.level(layout, piece.start, piece.end))
        if folder.rsplit("/", 1)[-1] == "app" or "/" not in folder:
            break
        folder = dirname(folder)
    return found


def _check_file(access: Access, path: str) -> list[Finding]:
    source = parse(access.repo.files[path])
    route = _ROUTE.match(path)
    findings = []
    for target in _targets(path, source):
        level, sure = Level.NONE, True
        # In a "use client" page, a check only hides things: the visitor controls the browser.
        if not (target.kind == "page" and source.is_client):
            level = max(access.level(path, start, end) for start, end in target.parts)
        if target.kind != "server action" and route:
            outside, sure = middleware_level(access, route[1], address(route[3]))
            level = max(level, outside if sure else Level.NONE)
            sure = sure or outside is Level.NONE
            if target.kind == "page" and route[2] == "app":
                level = max(level, _layouts(access, path))
        if level is not Level.ADMIN:
            line = source.line(target.line_at)
            findings.append(_finding(path, line, target.kind, level, source.is_client, sure))
    return findings


def _finding(path: str, line: int, kind: str, level: Level, client: bool, sure: bool) -> Finding:
    if level is Level.SIGNED_IN:
        message = (
            f"This admin {kind} only checks that somebody is signed in, not that they are an "
            "admin. If people can sign up, any of them can use it."
        )
    elif not sure:
        message = (
            f"This admin {kind} has no check of its own. There is one in the middleware, but "
            "BREAK could not work out whether its matcher includes this address."
        )
    else:
        message = f"Anyone can use this admin {kind}: BREAK found no check of who is asking."
        if kind == "page" and client:
            message += ' A check inside a "use client" page only hides things in the browser.'
        if kind == "server action":
            message += " An action can be called directly, without opening the page."
    guidance = (
        "On the server, get the signed-in user, look up their role in your database, and stop "
        "(redirect, notFound() or status 403) if they are not an admin. Do this in every admin "
        "page, route and server action, because a layout or middleware doesn't protect all of "
        "them. Don't trust a role from the request, a plain cookie or Supabase's user_metadata: "
        "users can change those."
    )
    rule = SIGNED_IN_ONLY if level is Level.SIGNED_IN else NO_CHECK
    return Finding(
        rule,
        path,
        line,
        message,
        guidance,
        Label.DETECT_ONLY,
        "CWE-862: Missing Authorization",
        "API5:2023 Broken Function Level Authorization",
    )


def check(repo: Repo) -> list[Finding]:
    access = Access(repo)
    findings = []
    for path in repo.files:
        if is_code(path) and is_admin_path(path):
            findings += _check_file(access, path)
    return findings
