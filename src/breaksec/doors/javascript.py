"""The doors of JavaScript and TypeScript apps.

Next.js (pages, route handlers, server actions, pages/api), Express, Hono, Fastify, TanStack Start,
Supabase edge functions, Firebase functions, Vercel functions, and the pages of apps that run in the
browser. `_js_guards.py` finds out who gets through, `_js_data.py` what is behind the door.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice, pairwise
from pathlib import PurePosixPath

from breaksec.app_code import test_files
from breaksec.checks.auth._app_kind import SERVER_CODE, Kind, app_of, packages_in
from breaksec.checks.auth._browser_pages import _ELEMENT, _LAZY, _ROUTE_PATH
from breaksec.checks.auth._routes import Route, Routes, routes_of
from breaksec.checks.auth._t01_code import (
    INLINE_ACTION,
    Source,
    default_export,
    exported_by,
    find_declaration,
    imported_file,
    is_code,
    parse,
)
from breaksec.checks.auth._t01_middleware import _MATCHER, _TEXT, matcher_covers
from breaksec.doors._door import Does, Door, Opens
from breaksec.doors._js_code import Span
from breaksec.doors._js_data import Data
from breaksec.doors._js_guards import Guards
from breaksec.doors._js_values import Pass
from breaksec.models import Repo

_OPENS = {
    Pass.ANYONE: Opens.EVERYONE,
    Pass.MAYBE: Opens.EVERYONE,
    Pass.WEAK: Opens.UNSURE,
    Pass.ACCOUNT: Opens.ACCOUNT,
    Pass.UNKNOWN: Opens.UNSURE,
    Pass.OWNER: Opens.ACCOUNT,
    Pass.CERTAIN: Opens.CERTAIN,
    Pass.NOBODY: Opens.EVERYONE,
}
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_NEXT_FILE = re.compile(r"^(?:src/)?(app|pages)/(.+)\.(?:tsx|ts|jsx|js|mjs|mdx)$")
_MIDDLEWARE = tuple(f"{a}{b}.{c}" for a in ("", "src/") for b in ("middleware", "proxy")
                    for c in ("ts", "js", "tsx", "mjs"))  # fmt: skip
# export { GET, POST } from "./x", export { handler as GET }, export const { GET, POST } = handlers
_EXPORTED = re.compile(
    r"^export\s+(?:const\s+)?\{([^{}]{1,500})\}(?:\s*from\s*[\"']([^\"'\n]{1,300})|\s*=)?", re.M
)
_ACTION_NAME = re.compile(
    r"(?:\bfunction\s*(\w+)\s*|\b(?:const|let)\s+(\w+)\s*(?::[^=\n]{1,100})?=\s*(?:async\s*)?(?:\w+\(\s*)?(?:async\s*)?)$"
)
# pages/api has one function for all methods.
_METHOD_CASE = re.compile(r"\bcase\s?[\"'](GET|POST|PUT|PATCH|DELETE)[\"']\s?:|\bdefault\s?:")
_METHOD_IF = re.compile(
    r"\bif\s?\(\s?[\w.]{0,20}\bmethod\s?===?\s?[\"'](GET|POST|PUT|PATCH|DELETE)[\"']\s?\)\s?(\{)"
)
_ONLY_METHOD = re.compile(r"\bmethod\s?!==?\s?[\"'](GET|POST|PUT|PATCH|DELETE)[\"']")
# A check in the browser: useAuth(), <ProtectedRoute>, if (!user) navigate("/login")
_BROWSER_CHECK = re.compile(
    r"\buse(?:Auth|User|Session|CurrentUser|Admin|Role|Require\w*|Profile|Supabase(?:User|Session))\w{0,20}\("
    r"|\bauth\.(?:getUser|getSession|onAuthStateChange|currentUser)|\bonAuthStateChanged\("
    r"|<(?:Protected|Private|Require|Admin(?:Route|Guard|Only)|Auth(?:Guard|Route|enticated)|SignedIn|Guard)\w{0,20}"
    r"|\bis(?:Admin|Authenticated|LoggedIn|SignedIn)\b|\b(?:require|ensure)(?:Auth|User|Admin|Login|Session)\w{0,20}\("
)
_GUARD_ELEMENT = re.compile(
    r"(?i)protect|private|require|guard|auth|admin(?:route|only)|signedin|restrict"
)
_START_PAGE = re.compile(
    r"\bcreate(?:Lazy)?(File|Root)Route(?:WithContext)?(?:<[^<>]{0,100}>\(\))?\(\s*(?:[\"'`]([^\"'`\n]{0,300})[\"'`])?"
)
_COMPONENT = re.compile(r"\bcomponent\s?:\s?(\w+)")
_SERVES = re.compile(r"\b(?:Deno\.serve|(?<!\.)serve)\s?(?=\()|^export\s+default\b", re.M)
_EDGE = re.compile(r"(?:^|/)supabase/functions/([^/_][^/]{0,100})/index\.(?:ts|js|tsx|mts)$")
_FIREBASE = re.compile(
    r"^(?:export\s+const\s+(\w{1,80})(?:\s?:[^=\n]{1,100})?|(?:module\.)?exports\.(\w{1,80}))\s?=\s?(?=[^;=]{0,400}?\bon(Call|Request)(?:<[^<>()]{0,100}>)?\()",
    re.M,
)
_TAG_END = re.compile(r"[{>]")
_MAX = 3_000  # doors of one kind; only matters in hostile repos

Judged = tuple[Pass, Does, bool]


class _Doors:
    def __init__(self, repo: Repo) -> None:
        self.repo, self.tests = repo, test_files(repo)
        self.routes: Routes = routes_of(repo)
        self.guards = Guards(repo)
        self.data = Data(self.guards)
        self.paths = [p for p in repo.files if is_code(p) and p not in self.tests]

    def door(
        self, name: str, kind: str, path: str, at: int, spans: list[Span], *others: Pass,
        skip: tuple[Span, ...] = (), url: str | None = None,
    ) -> Door:  # fmt: skip
        """Judge the code in these places of a file. `others`: checks that run before it."""
        own = [self.guards.wall(path, a, b, "handler", url, 0, skip) for a, b in spans]
        does, personal, ruled = self.data.behind(path, spans, skip)
        level = max([*own, *others], default=Pass.ANYONE)
        personal = personal or Pass.OWNER in own or self.data.compares_owner(path, spans)
        if ruled and level is Pass.ANYONE and does is not Does.READS:
            level = Pass.WEAK  # the page lets everyone in, but the database has its own rules
        line = parse(self.repo.files[path]).line(at)
        shows = does is Does.SHOWS
        return Door(name, kind, _OPENS[level], does, path, line, personal and not shows)

    # --- Next.js ---

    def next_app(self) -> Iterator[Door]:
        for path in self.paths:
            folder, kind = app_of(self.repo, path)
            if kind is not Kind.OTHER or not self._is_next(folder):
                continue
            place = _NEXT_FILE.match(path[len(folder) :])
            if not place and "use server" not in self.repo.files[path]:
                continue  # reading the code takes time, and most files are no doors
            source = parse(self.repo.files[path])
            if place and "(." not in place[2] and "@" not in place[2]:
                parts = place[2].split("/")
                file = parts.pop()
                if place[1] == "app" and file == "page":
                    yield from self._app_page(folder, path, source, _url(parts))
                elif place[1] == "app" and file == "route":
                    yield from self._handlers(folder, path, source, _url(parts))
                elif place[1] == "pages" and not re.match(r"_|404$|500$", file):
                    url = _url(parts + [file] * (file != "index"))
                    if url == "/api" or url.startswith("/api/"):
                        yield from self._api(folder, path, source, url)
                    else:
                        yield from self._old_page(folder, path, source, url)
            yield from self._actions(path, source)

    def _is_next(self, folder: str) -> bool:
        manifest = self.repo.files.get(f"{folder}package.json")
        if manifest is None:
            return True
        packages = packages_in(manifest)
        return "next" in packages or any(
            f"{folder}next.config.{e}" in self.repo.files for e in ("js", "ts", "mjs", "cjs")
        )

    def _app_page(self, folder: str, path: str, source: Source, url: str) -> Iterator[Door]:
        places = default_export(source)
        if not places and path.endswith(".mdx"):
            places = [(0, 0)]
        if not places:
            passed = self._passed_on(path, source, "default")  # export { default } from "./x"
            if not passed:
                return
            places, before = [(0, 0)], [self._middleware(folder, url), self._layouts(folder, path)]
            file, start, end = passed
            inner = self.door(url, "page", file, start, [(start, end)], *before)
            yield Door(url, "page", inner.opens, inner.does, path, 1, inner.personal)
            return
        before = [self._middleware(folder, url), self._layouts(folder, path)]
        yield self._page(url, path, source, places, before)

    def _page(
        self, url: str, path: str, source: Source, places: list[Span], before: list[Pass]
    ) -> Door:
        if not source.is_client:
            # A layout that asks for a role is a check of who is asking; a login is not.
            return self.door(url, "page", path, places[0][0], places, *before)
        # The visitor's own browser runs this page, so its checks only hide things.
        level = max(before)
        if level < Pass.WEAK and _checks_in_browser(source, places):
            level = Pass.WEAK
        return Door(url, "page", _OPENS[level], Does.SHOWS, path, source.line(places[0][0]))

    def _old_page(self, folder: str, path: str, source: Source, url: str) -> Iterator[Door]:
        places, before = default_export(source), [self._middleware(folder, url)]
        if not places:
            return
        server = source.by_name.get("getServerSideProps")
        if server:
            yield self.door(url, "page", path, places[0][0], [(server.start, server.end)], *before)
            return
        level = max(before)
        if level < Pass.WEAK and _checks_in_browser(source, places):
            level = Pass.WEAK
        yield Door(url, "page", _OPENS[level], Does.SHOWS, path, source.line(places[0][0]))

    def _handlers(self, folder: str, path: str, source: Source, url: str) -> Iterator[Door]:
        """GET, POST... in a route.ts"""
        before, found, lost = self._middleware(folder, url), {}, set()
        for piece in source.pieces:
            if piece.exported and piece.name in _METHODS:
                found[piece.name] = piece.start, [(piece.start, piece.end)]
        for match in _EXPORTED.finditer(source.code):
            for part in match[1].split(","):
                words = re.findall(r"\w+", part)
                if not words or words[-1] not in _METHODS:
                    continue
                place = find_declaration(self.repo, path, words[0]) if not match[2] else None
                if place and place[0] == path:
                    found[words[-1]] = match.start(), [(place[1].start, place[1].end)]
                elif passed := (
                    (place[0], place[1].start, place[1].end)  # import { GET } and export { GET }
                    if place
                    else self._passed_on(path, source, words[0], match[2])
                ):
                    inner = self.door("", "address", passed[0], passed[1], [passed[1:]], before)
                    line = source.line(match.start())
                    name = f"{words[-1]} {url}"
                    yield Door(name, "address", inner.opens, inner.does, path, line, inner.personal)
                else:  # made by a package, such as next-auth's handlers
                    found[words[-1]] = match.start(), []
                    origin = match[2] or source.imports.get(words[0], ("", ""))[1]
                    if origin.startswith((".", "@/", "~/")):  # a file that BREAK can't find
                        lost.add(words[-1])
        for method, (at, spans) in found.items():
            named = _named_function(source, spans)
            unknown = Pass.WEAK if method in lost else Pass.ANYONE
            yield self.door(f"{method} {url}", "address", path, at, spans + named, before, unknown)

    def _passed_on(
        self, path: str, source: Source, name: str, origin: str | None = None
    ) -> tuple[str, int, int] | None:
        """Where the function is that this file only passes on from another file."""
        if origin is None:
            match = re.search(
                r"^export\s*\{[^{}]*\bdefault\b[^{}]*\}\s*from\s*[\"']([^\"'\n]+)",
                source.code,
                re.M,
            )
            origin = match[1] if match else ""
        file = imported_file(self.repo, path, origin) if origin else None
        if not file:
            return None
        if name == "default":
            places = default_export(parse(self.repo.files[file]))
            return (file, *places[0]) if places else None
        file, name = exported_by(self.repo, file, name)
        piece = parse(self.repo.files[file]).by_name.get(name)
        return (file, piece.start, piece.end) if piece else None

    def _api(self, folder: str, path: str, source: Source, url: str) -> Iterator[Door]:
        """pages/api: one function for all methods, so each method gets only its own part."""
        places, before = default_export(source), self._middleware(folder, url)
        if places:
            for method, skip in _by_method(source, places[-1] if len(places) == 1 else places[0]):
                name = f"{method} {url}" if method else url
                yield self.door(name, "address", path, places[0][0], places, before, skip=skip)

    def _actions(self, path: str, source: Source) -> Iterator[Door]:
        """Server actions: anyone can call them, also without opening the page."""
        if source.is_server_actions:
            listed = {
                re.findall(r"\w+", part)[0]
                for match in _EXPORTED.finditer(source.code)
                if not match[2]
                for part in match[1].split(",")
                if part.strip()
            }
            for piece in source.pieces:
                text = source.bare[piece.start : piece.end]
                is_function = re.search(r"\bfunction\b|=>|=\s*\w[\w.]*\(", text)
                if (piece.exported or piece.name in listed) and is_function:
                    if re.match(r"(?:export\s+)?(?:type|interface|enum)\b|[^=]*=\s*z\.", text):
                        continue
                    name = piece.name or PurePosixPath(path).stem
                    yield self.door(name, "action", path, piece.start, [(piece.start, piece.end)])
            return
        if "use server" not in source.code:
            return
        for match in islice(INLINE_ACTION.finditer(source.code), 100):
            span = match.start(), source.pairs.get(match.start(2), match.end())
            named = _ACTION_NAME.search(source.bare[max(span[0] - 150, 0) : span[0]])
            name = (named[1] or named[2]) if named else f"form in {PurePosixPath(path).name}"
            yield self.door(name, "action", path, span[0], [span])

    def _layouts(self, folder: str, path: str) -> Pass:
        """The strictest check in the layouts above a page in app/."""
        found = [Pass.ANYONE]
        for parent in list(PurePosixPath(path).parents)[:30]:
            for ending in ("tsx", "jsx", "js", "ts"):
                layout = str(parent / f"layout.{ending}")
                source = parse(self.repo.files.get(layout, ""))
                if not source.is_client:
                    found += [self.guards.wall(layout, *p) for p in default_export(source)]
            if parent.name == "app" and f"{parent.parent}/" in (folder, f"{folder}src/", "./"):
                break
        return max(found)

    def _middleware(self, folder: str, url: str) -> Pass:
        """What middleware.ts (or proxy.ts) asks of the visitors of this address."""
        path = next((folder + n for n in _MIDDLEWARE if folder + n in self.repo.files), None)
        if path is None:
            return Pass.ANYONE
        source = parse(self.repo.files[path])
        config, urls = _MATCHER.search(source.code), {url, re.sub(r"^/\[[^/]*\]", "", url) or "/"}
        end, unclear = len(source.code), False
        if config:
            stop = source.statement_end(config.end(), 5000)
            if source.bare[config.end() :].lstrip()[:1] == "[":
                opener = source.bare.find("[", config.end())
                stop = source.pairs.get(opener, stop)
            covers = [
                matcher_covers(m, u)
                for m in _TEXT.findall(source.code[config.end() : stop])
                for u in urls
            ]
            if covers and True not in covers:
                if None not in covers:
                    return Pass.ANYONE
                unclear = True
        level = Pass.ANYONE
        if re.search(r"next-auth/middleware", source.code) and "withAuth" not in source.code:
            level = Pass.ACCOUNT
        for piece in source.pieces:
            is_way_in = piece.default or piece.name in ("middleware", "proxy")
            if is_way_in and piece.end <= end:
                level = max(level, self.guards.wall(path, piece.start, piece.end, "guard", url))
                level = max(
                    level, self._authorized(path, source.code[piece.start : piece.end], url)
                )
        for start, stop in default_export(source):
            level = max(level, self.guards.wall(path, start, stop, "guard", url))
        if re.search(r"\bauth\s+as\s+(?:middleware|proxy|default)\b", source.code):
            level = max(level, self._authorized(path, "auth", url))
        return min(level, Pass.WEAK) if unclear else level

    def _authorized(self, path: str, text: str, url: str) -> Pass:
        """next-auth: callbacks: { authorized({ auth, request }) { return !!auth } }"""
        if not re.search(r"\b(?:auth|withAuth|NextAuth)\b", text):
            return Pass.ANYONE
        for file, code in self.repo.files.items():
            if "authorized" not in code or not is_code(file) or file in self.tests:
                continue
            if app_of(self.repo, file)[0] != app_of(self.repo, path)[0]:
                continue
            source = parse(code)
            for match in re.finditer(r"\bauthorized\s?(?::\s?(?:async\s?)?)?(?=\()", source.bare):
                opener = source.pairs.get(source.bare.find("(", match.start()), len(source.bare))
                rest = re.compile(r"\s*(?:=>)?\s*").match(source.bare, opener + 1)
                end = (
                    source.pairs.get(rest.end(), 0)
                    if source.bare[rest.end() : rest.end() + 1] == "{"
                    else 0
                )
                end = end or source.statement_end(rest.end())
                scope = self.guards.scope(file, match.start(), end + 1)
                if re.search(r"\b(?:auth|token)\b", source.code[rest.end() : end + 1]):
                    level = scope.answer(True, "", 1)
                    if level >= Pass.ACCOUNT:
                        return level
                    return Pass.WEAK  # it depends on the address, in a way that BREAK can't follow
        return Pass.ACCOUNT if "withAuth" in text and "authorized" not in text else Pass.ANYONE

    # --- Express, Hono, Fastify and the server routes of TanStack Start ---

    def servers(self) -> Iterator[Door]:
        for route in self.routes.all[:_MAX]:
            if route.path in self.tests or not route.url or not route.address_known:
                continue
            if app_of(self.repo, route.path)[1] is Kind.BROWSER and not self._has_server(
                route.path
            ):
                continue
            yield self._route(route)

    def _has_server(self, path: str) -> bool:
        return bool(
            re.search(
                r"[\"'](?:express|hono|fastify|@hono/|https?://\S*hono)", self.repo.files[path]
            )
        )

    def _route(self, route: Route) -> Door:
        guards = [self._guard(*guard) for guard in route.guards]
        method = "ANY" if route.method == "ALL" else route.method
        name, line = f"{method} {route.url}", parse(self.repo.files[route.path]).line(route.start)
        found = [
            self.door(name, "address", file, piece.start, [(piece.start, piece.end)], *guards)
            for file, piece in route.handlers
        ]
        if not found:  # BREAK can't find the handler, so it can't see a check there either
            level = max(guards, default=Pass.ANYONE)
            source = parse(self.repo.files[route.path])
            text = source.bare[slice(*route.handler)]
            level = (
                Pass.WEAK if level is Pass.ANYONE and re.match(r"[\w.]+$", text.strip()) else level
            )
            return Door(name, "address", _OPENS[level], Does.SHOWS, route.path, line)
        rank, order = list(Does), [Opens.EVERYONE, Opens.UNSURE, Opens.ACCOUNT, Opens.CERTAIN]
        return Door(
            name,
            "address",
            max((d.opens for d in found), key=order.index),
            max((d.does for d in found), key=rank.index),
            route.path,
            line,
            any(d.personal for d in found) or Pass.OWNER in guards,
        )

    def _guard(self, path: str, start: int, end: int) -> Pass:
        """One middleware: requireLogin, requireRole("vet"), (req, res, next) => ..."""
        source = parse(self.repo.files[path])
        text = source.bare[start:end]
        if (
            "=>" in text.partition("(")[0] + text[:200]
            and not re.match(r"[\w.]+\(", text)
            or text.startswith(("function", "async"))
        ):
            return self.guards.wall(path, start, end, "guard")
        name = re.match(r"[\w$.]+", text)
        if not name:
            return Pass.ANYONE
        level = self.guards.scope(path, start, end)._named_guard(
            name[0], source.code[start:end], None, 0
        )
        roles = re.findall(r"[\"'`]\w+[\"'`]", source.code[start:end])
        if level is Pass.CERTAIN and roles and all(_is_everyones(role) for role in roles):
            return Pass.ACCOUNT
        return level

    # --- TanStack Start ---

    def start_functions(self) -> Iterator[Door]:
        for path in self.paths:
            if "createServerFn" not in self.repo.files[path]:
                continue
            source = parse(self.repo.files[path])
            for piece in source.pieces:
                text = source.bare[piece.start : piece.end]
                if (
                    piece.name
                    and re.search(r"=\s*createServerFn\b", text)
                    and SERVER_CODE.search(text)
                ):
                    span = piece.start, piece.end
                    yield self.door(piece.name, "action", path, piece.start, [span])

    # --- Functions in the cloud ---

    def cloud(self) -> Iterator[Door]:
        routed = {route.path for route in self.routes.all}
        for path in self.paths:
            is_api = path.startswith("api/") or "/api/" in path
            if not (_EDGE.search(path) or is_api or "firebase-functions" in self.repo.files[path]):
                continue
            source = parse(self.repo.files[path])
            if (edge := _EDGE.search(path)) and path not in routed:
                served = _SERVES.search(source.bare)
                at = served.start() if served else 0
                opener = source.bare.find("(", at)
                if served and served[0].endswith("serve"):
                    spans = [(at, source.pairs.get(opener, opener) + 1)]
                else:
                    spans = default_export(source)
                spans += _named_function(source, spans)
                yield self.door(f"/functions/v1/{edge[1]}", "address", path, at, spans)
            if "firebase-functions" in self.repo.files[path]:
                for match in _FIREBASE.finditer(source.bare):
                    piece = next(p for p in source.pieces if p.start <= match.start() < p.end)
                    spans = [(piece.start, piece.end)]
                    named = _named_function(source, spans)
                    if (
                        match[3] == "Request"
                        and path in routed
                        and re.search(
                            r"\((?:[^()]*,)?\s*\w+\s*\)\s*;?\s*$", source.bare[slice(*spans[0])]
                        )
                    ):
                        continue  # onRequest(app): the routes of that app are the doors
                    yield self.door(
                        match[1] or match[2], "address", path, match.start(), spans + named
                    )
            yield from self._vercel(path, source, routed)

    def _vercel(self, path: str, source: Source, routed: set[str]) -> Iterator[Door]:
        """Vercel serves each file in api/, next to an app of any kind."""
        folder, _ = app_of(self.repo, path)
        inside = re.match(r"api/((?:[^/_][^/]*/)*[^/_][^/]*)\.(?:ts|js|mjs)$", path[len(folder) :])
        if not inside or path in routed or f"{folder}package.json" not in self.repo.files:
            return
        url = "/api/" + re.sub(r"(?:^|/)index$", "", inside[1])
        methods = [p for p in source.pieces if p.exported and p.name in _METHODS]
        for piece in methods:
            yield self.door(
                f"{piece.name} {url}", "address", path, piece.start, [(piece.start, piece.end)]
            )
        places = default_export(source)
        if places and not methods:
            for method, skip in _by_method(source, places[0]):
                name = f"{method} {url}" if method else url
                yield self.door(name, "address", path, places[0][0], places, skip=skip)

    # --- Pages that run in the browser ---

    def browser(self) -> Iterator[Door]:
        """React Router and TanStack Router. Their pages can't protect anything: the tables can."""
        file_routes: dict[str, tuple[str, Source, str]] = {}
        with_pages: set[str] = set()
        apps: dict[str, str] = {}
        for path in self.paths:
            folder, kind = app_of(self.repo, path)
            text = self.repo.files[path]
            is_app = re.search(r"(?:^|/)(?:App|main)\.[jt]sx?$", path)
            if kind is Kind.OTHER or not (
                is_app or re.search(r"FileRoute|<Route\b|\bpath\s?:", text)
            ):
                continue
            source = parse(text)
            if "FileRoute" in text:
                for match in islice(_START_PAGE.finditer(source.code), 5):
                    if match[1] == "File" and match[2] is not None:
                        file_routes[path] = match[2], source, folder
            elif kind is Kind.BROWSER and re.search(r"<Route\b|\bpath\s?:", text):
                for door in self._router(path, source):
                    with_pages.add(folder)
                    yield door
            if is_app and kind is Kind.BROWSER:
                apps.setdefault(folder, path) if path.rpartition("/")[2].startswith(
                    "main"
                ) else apps.update({folder: path})
        guarded = {
            (folder, address)
            for path, (address, source, folder) in file_routes.items()
            if _BROWSER_CHECK.search(source.code)
            or re.search(r"\bbeforeLoad\b[\s\S]{0,1500}?\bredirect\(", source.code)
        }
        for path, (address, source, folder) in file_routes.items():
            component = _COMPONENT.search(source.code)
            last = address.rstrip("/").rpartition("/")[2]
            if not component and "createLazyFileRoute" not in source.code or last.startswith("_"):
                continue
            with_pages.add(folder)
            parents = ["/".join(address.split("/")[:n]) for n in range(1, address.count("/") + 2)]
            is_guarded = any((folder, parent) in guarded for parent in (*parents, address))
            opens = Opens.UNSURE if is_guarded else Opens.EVERYONE
            shown = source.by_name.get(component[1]) if component else None
            at = shown.start if shown else source.code.find("FileRoute")
            url = "/" + "/".join(
                p.rstrip("_") for p in address.split("/") if p and p[0] not in "_("
            )
            yield Door(url, "page", opens, Does.SHOWS, path, source.line(at))
        for folder, path in apps.items():
            if folder not in with_pages:  # an app of a single page
                source = parse(self.repo.files[path])
                places = default_export(source) or [(0, len(source.code))]
                opens = Opens.UNSURE if _checks_in_browser(source, places) else Opens.EVERYONE
                yield Door("/", "page", opens, Does.SHOWS, path, source.line(places[0][0]))

    def _router(self, path: str, source: Source) -> Iterator[Door]:
        """<Route path="/x" element={<Guard><X /></Guard>} /> or { path: "/x", element: ... }"""
        found = list(islice(_ROUTE_PATH.finditer(source.code), 1_000))
        tree = _route_tree(source)
        for match in found:
            above = [(a, b, address, text) for a, b, address, text in tree if a < match.start() < b]
            own = max(above, key=lambda t: t[0], default=None)
            if own is None:
                continue
            pieces = [address for _, _, address, _ in above if address]
            url = pieces[0] if len(pieces) == 1 else _joined(pieces)
            names = [m[1] or m[2] for m in _ELEMENT.finditer(own[3])]
            names = [name for name in names if name != "Route"]
            if not names or "Navigate" in names:
                continue
            guards = [
                n for _, _, _, text in above for m in _ELEMENT.finditer(text) if (n := m[1] or m[2])
            ]
            is_guarded = any(map(_GUARD_ELEMENT.search, guards)) or re.search(
                r"\b(?:loader|beforeEnter)\s?[:=]\s?\{?\s?\w*(?:[aA]uth|[rR]equire|[pP]rotect)",
                own[3],
            )
            place = self._component(path, names[-1])
            if place:
                file, start, end = place
                shown = parse(self.repo.files[file])
                is_guarded = is_guarded or _checks_in_browser(shown, [(start, end)])
                line = shown.line(start)
            else:
                file, line = path, source.line(match.start())
            opens = Opens.UNSURE if is_guarded else Opens.EVERYONE
            yield Door("/" + url.strip("/"), "page", opens, Does.SHOWS, file, line)

    def _component(self, path: str, name: str) -> tuple[str, int, int] | None:
        """Where the page is, also behind lazy(() => import("./Admin"))."""
        declared = find_declaration(self.repo, path, name)
        if not declared:
            return None
        file, piece = declared
        source = parse(self.repo.files[file])
        if lazy := _LAZY.search(source.code, piece.start, piece.end):
            target = imported_file(self.repo, file, lazy[1])
            places = default_export(parse(self.repo.files[target])) if target else []
            return (target, *places[0]) if places else None
        places = default_export(source) if piece.default else []
        return (file, *places[0]) if places else (file, piece.start, piece.end)


def _url(parts: list[str]) -> str:
    """app/(shop)/orders/page.tsx -> /orders"""
    return "/" + "/".join(p for p in parts if not p.startswith("("))


def _joined(parts: list[str]) -> str:
    """React Router: a path that starts with "/" already has the whole address."""
    url = ""
    for part in parts:
        url = part if part.startswith("/") else f"{url.rstrip('/').removesuffix('/*')}/{part}"
    return url


def _is_everyones(role: str) -> bool:
    return bool(re.fullmatch(r"(?i)[\"'`](?:user|member|customer|client|buyer|guest)[\"'`]", role))


def _checks_in_browser(source: Source, places: list[Span]) -> bool:
    return any(_BROWSER_CHECK.search(source.code, start, end) for start, end in places)


def _named_function(source: Source, spans: list[Span]) -> list[Span]:
    """`export const POST = withUser(savePost)`: where savePost is, in the same file."""
    found = []
    for start, end in spans:
        text = source.bare[start:end]
        if "=>" in text or re.search(r"\bfunction\b", text):
            continue
        for name in re.findall(r"[(,=]\s*(\w+)\s*(?=[,);\n]|$)", text):
            if piece := source.by_name.get(name):
                found.append((piece.start, piece.end))
    return found


def _by_method(source: Source, place: Span) -> list[tuple[str, tuple[Span, ...]]]:
    """(the method, the parts of the function that are for other methods)"""
    owned: list[tuple[str, Span]] = []
    cases = list(_METHOD_CASE.finditer(source.code, *place))
    for match, end in pairwise([*[(m, m.start()) for m in cases], (None, place[1])]):
        if match[0][1]:
            owned.append((match[0][1], (match[0].start(), end[1])))
    for match in _METHOD_IF.finditer(source.code, *place):
        owned.append((match[1], (match.start(2), source.pairs.get(match.start(2), match.end()))))
    methods = list(dict.fromkeys(method for method, _ in owned))
    if not methods:
        only = _ONLY_METHOD.findall(source.code[slice(*place)])
        return [(method, ()) for method in dict.fromkeys(only)] or [("", ())]
    return [(m, tuple(span for method, span in owned if method != m)) for m in methods]


def _route_tree(source: Source) -> list[tuple[int, int, str, str]]:
    """(start, end, address, its own code) of each <Route> and { path: ... }, outer first."""
    found, stack, bare = [], [], source.bare
    for match in islice(re.finditer(r"<Route\b|</Route>", bare), 2_000):
        if match[0] == "</Route>":
            if stack:
                start, head = stack.pop()
                found.append((start, match.end(), head))
            continue
        at, limit = match.end(), match.end() + 5000
        while (step := _TAG_END.search(bare, at, limit)) and step[0] == "{":
            at = source.pairs.get(step.start(), step.start()) + 1
        if not step:
            continue
        head = source.code[match.start() : step.end()]
        if bare[step.start() - 1] == "/":
            found.append((match.start(), step.end(), head))
        else:
            stack.append((match.start(), head))
    tree = [(a, b, _path_in(head), head) for a, b, head in found]
    for match in islice(
        re.finditer(
            r"\{(?=\s*(?:\w+\s?:[^{}]{0,200},\s*)?(?:path|element|Component|children)\s?:)", bare
        ),
        1_000,
    ):
        end = source.pairs.get(match.start())
        if end is None:
            continue
        nested = bare.find("children", match.start(), end)
        head = source.code[match.start() : nested if nested > 0 else end]
        if "element" in head or "omponent" in head or nested > 0 or "lazy" in head:
            tree.append((match.start(), end, _path_in(head), head))
    return sorted(tree)


def _path_in(head: str) -> str:
    match = _ROUTE_PATH.search(head)
    return match[1] if match else ""


_last: list[_Doors] = []


def _doors_of(repo: Repo) -> _Doors:
    if not _last or _last[0].repo is not repo:
        _last[:] = [_Doors(repo)]
    return _last[0]


def check(repo: Repo) -> list[Door]:
    if not any(map(is_code, repo.files)):
        return []
    doors = _doors_of(repo)
    found = [
        *doors.next_app(),
        *doors.servers(),
        *doors.start_functions(),
        *doors.cloud(),
        *doors.browser(),
    ]
    return list(dict.fromkeys(found))


def not_checked(repo: Repo) -> list[str]:
    """Routes that are missing from the list, so that the owner doesn't think it is complete."""
    if not any(map(is_code, repo.files)):
        return []
    doors = _doors_of(repo)
    lost = sum(
        count for path, count in doors.routes.not_followed().items() if path not in doors.tests
    )
    notes = []
    if lost:
        notes.append(
            f"ONLY PARTLY CHECKED: {lost} route(s) whose address or code BREAK can't work out"
        )
    used = [
        p for p in doors.paths if re.search(r"\bcreateTRPCRouter\(|\binitTRPC\b", repo.files[p])
    ]
    if used:
        notes.append("NOT CHECKED: the procedures of tRPC are not in this list")
    others = {"@remix-run/react", "@react-router/dev", "@sveltejs/kit", "nuxt", "astro"}
    manifests = [t for p, t in repo.files.items() if p.rpartition("/")[2] == "package.json"]
    if any(others & packages_in(text) for text in manifests):
        notes.append(
            "NOT CHECKED: pages of Remix, React Router's framework, SvelteKit, Nuxt or Astro"
        )
    if any(
        re.search(r"(?m)^\s*type\s+Mutation\b|\btypeDefs\b", repo.files[p]) for p in doors.paths
    ):
        notes.append("NOT CHECKED: GraphQL queries and mutations are not in this list")
    return notes
