"""Threat 1 for apps whose pages run in the browser: Vite, Create React App, TanStack Start.

A check in such a page only hides things. So BREAK follows the page to the Supabase tables and
functions it uses, also through imported hooks and components, and asks the SQL files who may
use those. For Firestore, it asks firestore.rules. TanStack Start's server functions are the
exception: t01_admin.py judges their code.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from breaksec.checks.auth._app_kind import (
    SERVER_CODE,
    WAY_IN,
    WAY_IN_NAME,
    Kind,
    app_of,
    is_admin_file,
    runs_in_browser,
)
from breaksec.checks.auth._firestore import Call, FirestoreRules, calls, firestore_rules
from breaksec.checks.auth._policies import Rules, Who, rules_for
from breaksec.checks.auth._t01_code import (
    default_export,
    find_declaration,
    imported_file,
    is_code,
    parse,
)
from breaksec.checks.auth._t02_database import PUBLIC, queries
from breaksec.models import Finding, Label, Repo
from breaksec.prompt import safe_path

# <Route path="/admin" element={<Guard><Admin /></Guard>} /> or { path: "/admin", element: ... }
_ROUTE_PATH = re.compile(r"\bpath\s?[=:]\s?\{?[\"'`](/?[^\"'`\n]{0,200})[\"'`]")
_ADMIN_URL = re.compile(r"(?i)(?:^|/)(?:super-?)?admin(?=[-/]|$)")
_ELEMENT = re.compile(r"<([A-Z]\w{0,80})|\b[cC]omponent\s?[=:]\s?\{?\s?([A-Z]\w{0,80})")
_NEXT_ROUTE = re.compile(r"<Route\b|\bpath\s?[=:]")
_WORD = re.compile(r"\b[A-Za-z_]\w{0,80}")
_LAZY = re.compile(r"\bimport\(\s*[\"']([^\"'\n]{1,300})[\"']")  # lazy(() => import("./Admin"))
_RPC = re.compile(r"\.rpc\(\s*[\"'`](\w{1,80})[\"'`]")
# .eq("user_id", user.id): the page asks for the visitor's own row, such as their role
_OWN_ID = re.compile(r"\s*(?:\w{1,40}[?!]?\.){0,3}(?:user|session)[?!]?\.id\b")
_OWN_DOCUMENT = re.compile(r"\s*(?:\w{1,40}[?!]?\.){0,3}(?:uid|userId)\b")
# export const Route = createFileRoute("/admin")({ component: AdminPage })
_START_PAGE = re.compile(
    r"\bcreate(?:Lazy)?FileRoute\([^{}]{0,200}\{[^;]{0,2000}?\bcomponent\s?:\s?(\w+)"
)
# These server functions answer who the visitor is, so everyone may call them.
_ASKS = re.compile(r"^(?:is|has|check|require|ensure|assert|verify)[A-Z]")

MAX_PIECES = 300  # that one page can lead to; only matters in hostile files

_GUIDANCE = (
    "In Supabase, open Authentication > Policies, or your files in supabase/migrations. Every "
    "table this page uses needs row-level security, with policies that only let admins in, for "
    "example: `create policy admins on orders for all to authenticated using "
    "(has_role(auth.uid(), 'admin'));`. Hiding the page or the link is not enough."
)
_FIREBASE_GUIDANCE = (
    "In firestore.rules, let only admins into every collection this page uses, for example: "
    "`allow read, write: if request.auth.token.admin == true;`. Set that claim on a server, with "
    "firebase-admin's setCustomUserClaims, and publish the rules. Hiding the page or the link is "
    "not enough."
)
_WHY = "This admin page runs in the visitor's browser, so a check in the page only hides things. "


class Place(NamedTuple):
    path: str
    start: int
    end: int


class Use(NamedTuple):
    name: str  # of a table or a database function
    command: str  # select, insert, ... or rpc
    call: Call | None = None  # for Firestore


class _Pages:
    """Follows pages to the tables they use, and remembers what it saw in each piece."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self._known: dict[Place, tuple[list[Use], list[Place]]] = {}

    def _look(self, place: Place) -> tuple[list[Use], list[Place]]:
        """(the tables used right here, the code that this code uses)"""
        if place not in self._known:
            path, start, end = place
            source = parse(self.repo.files[path])
            kind = app_of(self.repo, path)[1]
            if kind is Kind.START and not runs_in_browser(kind, path, source.bare[start:end]):
                return self._known.setdefault(place, ([], []))  # judged by its own code
            uses = [Use(m[1], "rpc") for m in _RPC.finditer(source.code, start, end)]
            for query in queries(source, start, end):
                own = any(_OWN_ID.match(source.code, at) for _, at in query.filters)
                if query.supabase and not (own and query.method == "select"):
                    uses.append(Use(query.table, query.method))
            for call in calls(source, start, end):
                own = any(_OWN_DOCUMENT.match(source.code, at) for _, at in call.reference.ids)
                if not (own and call.command == "select"):
                    uses.append(Use(call.table, call.command, call))
            known = source.by_name.keys() | source.imports.keys()
            names = known & set(_WORD.findall(source.bare, start, end))
            found = [find_declaration(self.repo, path, name) for name in sorted(names)]
            leads = [Place(file, piece.start, piece.end) for file, piece in filter(None, found)]
            for lazy in _LAZY.finditer(source.code, start, end):
                file = imported_file(self.repo, path, lazy[1])
                leads += self.component(file) if file else []
            self._known[place] = uses, leads
        return self._known[place]

    def component(self, path: str) -> list[Place]:
        """The page in a file: its default export, or else its first exported component."""
        source = parse(self.repo.files[path])
        places = default_export(source) or [
            (p.start, p.end) for p in source.pieces if p.exported and p.name[:1].isupper()
        ]
        return [Place(path, *place) for place in places[:1]]

    def follow(self, page: Place) -> tuple[set[Place], list[Use]]:
        """Everything a page leads to, and the tables that are used there."""
        seen, todo, uses = {page}, [page], []
        while todo and len(seen) < MAX_PIECES:
            place = todo.pop()
            here, leads = self._look(place)
            uses += here
            todo += set(leads) - seen
            seen.update(leads)
        return seen, uses

    def routed(self, path: str) -> Iterator[Place]:
        """The pages that a router in this file shows below /admin."""
        source = parse(self.repo.files[path])
        for route in _ROUTE_PATH.finditer(source.code):
            if not _ADMIN_URL.search(route[1]) or WAY_IN.search(route[1]):
                continue
            end = route.end() + 500
            after = _NEXT_ROUTE.search(source.bare, route.end(), end)
            elements = _ELEMENT.finditer(source.bare, route.end(), after.start() if after else end)
            names = [m[1] or m[2] for m in elements]
            found = [find_declaration(self.repo, path, name) for name in names]
            for file, piece in list(filter(None, found))[-1:]:  # the innermost one
                place = Place(file, piece.start, piece.end)
                lazy = _LAZY.search(parse(self.repo.files[file]).code, piece.start, piece.end)
                target = file if piece.default else None
                target = imported_file(self.repo, file, lazy[1]) if lazy else target
                yield from self.component(target) if target else [place]


def _shown(name: str) -> str:
    """The name of a table, unless it reads like a sentence: messages can end up in an AI."""
    return f'"{name}"' if safe_path(name) == name else "a table with an unusual name"


def _apps(repo: Repo) -> dict[tuple[str, Kind], list[str]]:
    """The code files of each app, without those that can't have pages in the browser."""
    apps: dict[tuple[str, Kind], list[str]] = {}
    for path in filter(is_code, repo.files):
        app = app_of(repo, path)
        if app[1] is not Kind.OTHER:
            apps.setdefault(app, []).append(path)
    return apps


def _finding(
    repo: Repo, page: Place, rule: str, message: str, label: Label, guidance: str = _GUIDANCE
) -> Finding:
    source = parse(repo.files[page.path])
    # In TanStack Start, point at the component and not at the route that names it.
    named = _START_PAGE.match(source.bare, source.bare.find("create", page.start), page.end)
    shown = source.by_name.get(named[1]) if named else None
    line = source.line(shown.start if shown else page.start)
    cwe, owasp = "CWE-862: Missing Authorization", "A01:2025 Broken Access Control"
    return Finding(rule, page.path, line, _WHY + message, guidance, label, cwe, owasp)


def _open_uses(
    uses: list[Use], rules: Rules, firestore: FirestoreRules
) -> tuple[list[Use], list[Use]]:
    """(what people who are not admins can use too, what the SQL files don't tell)"""
    found, unknown = [], []
    for use in sorted(set(uses), key=lambda use: use[:2]):
        if use.call:
            who = firestore.who(use.call)
        elif use.command == "rpc":
            who = rules.who_calls(use.name)
        else:
            who = rules.who(use.name, use.command)
        if who is Who.UNKNOWN:  # a missing firestore.rules is reported by threat 14
            unknown += [] if use.call else [use]
        elif who is Who.OPEN and not (use.command == "select" and PUBLIC.search(use.name)):
            found.append(use)
    return found, unknown


def check_pages(repo: Repo) -> list[Finding]:
    return [finding for finding, _ in _judge_pages(repo)]


def open_tables(repo: Repo) -> set[str]:
    """The tables that an admin page uses although everyone can."""
    return {name for _, names in _judge_pages(repo) for name in names}


def _judge_pages(repo: Repo) -> list[tuple[Finding, set[str]]]:
    """(the finding, the tables that it is about)"""
    findings = []
    for (folder, kind), paths in _apps(repo).items():
        pages, rules = _Pages(repo), rules_for(repo, folder)
        firestore = firestore_rules(repo, folder)
        found = [page for path in paths for page in pages.routed(path)]
        files = [p for p in paths if p.endswith(("x", ".js")) and is_admin_file(p, kind)]
        files.sort(key=lambda p: "/components/" in p)  # pages first, then what they show
        found += [page for path in files for page in pages.component(path)]
        covered: set[Place] = set()
        unclear: dict[str, Place] = {}  # table -> the first page that uses it
        for page in dict.fromkeys(found):
            if page in covered:
                continue
            seen, uses = pages.follow(page)
            covered |= seen
            opened, unknown = _open_uses(uses, rules, firestore)
            for use in unknown:
                unclear.setdefault(use.name, page)
            if opened:
                writes = [use for use in opened if use.command != "select"]
                name, command, call = (writes or opened)[0]
                verb = {"select": "read", "rpc": "call"}.get(command, "change")
                message = (
                    f"The database has to refuse everyone else, but it also lets people who are "
                    f"not admins {verb} {_shown(name)}."
                )
                # Some tables are meant to be read by everyone.
                label = Label.DETECT_ONLY if writes else Label.MANUAL_CHECK
                rule = "breaksec.t01.admin-data-open"
                guidance = _FIREBASE_GUIDANCE if call else _GUIDANCE
                finding = _finding(repo, page, rule, message, label, guidance)
                findings.append((finding, {use.name for use in opened}))
        if unclear:
            names = ", ".join(_shown(name) for name in sorted(unclear)[:5])
            more = f" and {len(unclear) - 5} more" if len(unclear) > 5 else ""
            message = (
                f"Only the database can refuse people who are not admins, and BREAK can't see its "
                f"rules for {names}{more}: this repo has no SQL file that creates them."
            )
            page = next(iter(unclear.values()))
            rule = "breaksec.t01.admin-policies-not-seen"
            findings.append((_finding(repo, page, rule, message, Label.MANUAL_CHECK), set()))
    return findings


def admin_server_code(repo: Repo) -> list[Place]:
    """TanStack Start: the server functions and server routes that are meant for admins."""
    places: dict[Place, None] = {}
    for (_, kind), paths in _apps(repo).items():
        for path in paths if kind is Kind.START else ():
            source = parse(repo.files[path])
            is_admin = is_admin_file(path, kind)
            for piece in source.pieces:
                place = Place(path, piece.start, piece.end)
                name = piece.name
                if not SERVER_CODE.search(source.bare, piece.start, piece.end):
                    continue
                if "createMiddleware" in source.bare[piece.start : piece.end]:
                    continue  # it protects others
                if _ASKS.match(name) or WAY_IN_NAME.search(name):
                    continue
                if is_admin or "admin" in name.lower():
                    places[place] = None
            for name in source.imports if is_admin else ():
                # An admin route uses a function that changes data, from a file such as users.ts
                declared = find_declaration(repo, path, name)
                if declared and not _ASKS.match(name):
                    file, piece = declared
                    other = parse(repo.files[file])
                    if "createServerFn" in other.bare[piece.start : piece.end] and any(
                        query.writes for query in queries(other, piece.start, piece.end)
                    ):
                        places[Place(file, piece.start, piece.end)] = None
    return list(places)
