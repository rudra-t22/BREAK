"""The doors of JavaScript and TypeScript apps.

Next.js (pages, route handlers, server actions, pages/api), Express, Hono, Fastify, TanStack Start,
Supabase edge functions, Firebase functions, and the pages of apps that run in the browser.
`_js_checks.py` finds out who gets through, `_js_data.py` what is behind the door.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace
from functools import cached_property
from itertools import islice, pairwise
from pathlib import PurePosixPath

from breaksec.app_code import _TOOL, test_files
from breaksec.checks.auth._app_kind import Kind, app_of, packages_in
from breaksec.checks.auth._browser_pages import _ELEMENT, _LAZY, _ROUTE_PATH
from breaksec.checks.auth._routes import Route, routes_of
from breaksec.checks.auth._t01_access import Level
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
from breaksec.doors._door import Does, Door, Opens, Reason, Why
from breaksec.doors._js_address import Visit
from breaksec.doors._js_checks import Checks, Place
from breaksec.doors._js_code import Span
from breaksec.doors._js_data import Data
from breaksec.doors._js_pass import (
    Pass,
    Proof,
    at_most_weak,
    because,
    both,
    for_team,
    least,
    opens,
    others,
    reasons,
)
from breaksec.models import Repo
from breaksec.safety import MAX_FILE_BYTES, is_test_code

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_NEXT_FILE = re.compile(r"(?:src/)?(app|pages)/((?:[^@]*/)?)([^/@]+)\.(?:tsx|ts|jsx|js|mjs|mdx)$")
_MIDDLEWARE = [f"{a}{b}.{c}" for a in ("", "src/") for b in ("middleware", "proxy")
               for c in ("ts", "js", "mjs")]  # fmt: skip
# export { GET, POST } from "./x", export { handler as GET }, export const { GET } = handlers
# Like _PIECE in _t01_code.py: export can follow spaces, ";" or "}".
_AT_START = r"(?:^|(?<=[;}]))[ \t]*"
# No limit on the list: it ends at the next brace, so this stays quick.
_EXPORTED = re.compile(
    _AT_START + r"export\s+(?:const\s+)?\{([^{}]*)\}(?:\s*from\s*[\"']([^\"'\n]{1,300}))?", re.M
)
# export * from "./x": what it passes on is in that file
_EXPORTS_ALL = re.compile(
    _AT_START + r"export\s*\*[^\"';\n]{0,100}from\s*[\"']([^\"'\n]{1,300})", re.M
)
# export function GET, also indented or behind a comment
_DECLARES_METHOD = re.compile(
    r"\bexport\s+(?:async\s+)?(?:function|const|let|var)\s+(GET|POST|PUT|PATCH|DELETE)\b"
)
# export default save;
_DEFAULT_IMPORTED = re.compile(_AT_START + r"export\s+default\s+(\w+)[ \t]*;?[ \t]*$", re.M)
# "use server" as the first thing in a function or a file. Group 1 is the quote before it.
_DIRECTIVE = re.compile(r"(?:^|[{;])[ \t]{0,40}([\"'])use server\1", re.M)
_FUNCTION = re.compile(r"\bfunction\b|=>|=\s*(?!z\.)\w[\w.]*\(")
_ACTION_NAME = re.compile(
    r"(?:\bfunction\s*(\w+)\s*|\b(?:const|let)\s+(\w+)\s*(?::[^=\n]{1,100})?=\s*(?:async\s*)?)$"
)
# pages/api has one function for all methods.
_METHOD_CASE = re.compile(r"\bcase\s?[\"']([A-Z]{3,6})[\"']\s?:|\bdefault\s?:")
_METHOD_IF = re.compile(
    r"\bif\s?\([\w.\s]{0,20}\bmethod\s?===?\s?[\"']([A-Z]{3,6})[\"']\s?\)\s?(\{)"
)
_ONLY_METHOD = re.compile(r"\bmethod\s?!==?\s?[\"']([A-Z]{3,6})[\"']")
# A check in the browser: useAuth(), <ProtectedRoute>, onAuthStateChanged()
_BROWSER_CHECK = re.compile(
    r"\buse(?:Auth|User|Session|CurrentUser|Admin|Role|Require|Profile|Supabase)\w{0,20}\("
    r"|\bauth\.(?:getUser|getSession|currentUser)|\bon_?AuthStateChanged?\(|\bis(?:Admin|LoggedIn"
    r"|Authenticated|SignedIn)\b|\b(?:require|ensure)(?:Auth|User|Admin|Login|Session)"
    r"|<\w{0,20}(?:Protected|Private|Require|Guard|SignedIn)|\bbeforeLoad\b[\s\S]{0,1500}?redirect\("
)
_FILE_ROUTE = re.compile(r"\bcreate(?:Lazy)?FileRoute\(\s*[\"'`]([^\"'`\n]{0,300})[\"'`]")
_COMPONENT = re.compile(r"\bcomponent\s?:\s?(\w+)")
_ROUTE_START = re.compile(r"<Route\b|</Route>|\{(?=[^{}]{0,200}?\b(?:path|element|children)\s?:)")
_TAG_END = re.compile(r"[{>]")
_EDGE = re.compile(r"(?:^|/)supabase/functions/([^/_][^/]{0,100})/index\.(?:ts|js|tsx|mts)$")
_SERVES = re.compile(r"\b(?:Deno\.|(?<!\.))serve\s?(?=\()")
_FIREBASE = re.compile(
    _AT_START + r"(?:export\s+const\s+(\w{1,80})|(?:module\.)?exports\.(\w{1,80}))\s?=\s?"
    r"(?=[^;=]{0,400}?\bon(?:Call|Request)(?:<[^<>()]{0,100}>)?\()", re.M,
)  # fmt: skip
_OTHERS = {"@remix-run/react", "@react-router/dev", "@sveltejs/kit", "nuxt", "astro"}
# These only matter in huge or hostile repos. When one is reached, a warning says so.
_MAX_ACTIONS = 1_000  # server actions in one file, written inside a function or passed on
_MAX_PAGES = 5_000  # <Route> tags and route objects in one file
# Vercel makes a public function of each such file in api/. A helper without one of these exports
# can't answer: export default, module.exports, export function GET, export { handler as POST }
_METHOD = f"(?:{'|'.join((*_METHODS, 'HEAD', 'OPTIONS'))})"
_HANDLER = re.compile(
    r"^[ \t]{0,20}(?:export\s+default\b(?!\s+(?:interface|type)\b)"
    rf"|(?:module\.)?exports(?:\.(?:default|{_METHOD}))?\s?=(?!\s{{0,20}}\{{)"
    rf"|export\s+(?:async\s+)?(?:function|const)\s+{_METHOD}\b"
    rf"|export\s+(?:const\s+)?\{{(?=[^{{}}]*?\b(?:default|{_METHOD})\b))",
    re.M,
)
_LOADS = re.compile(r"(?:\bfrom|\brequire\(|\bimport\(?)\s?[\"']([^\"'\n]{1,300})[\"']")
# Ways to answer requests that BREAK doesn't read. Netlify functions:
_NETLIFY = re.compile(r"(?:^|/)netlify/(?:edge-)?functions/")
_NETLIFY_HANDLER = re.compile(
    r"\bexport\s+(?:default\b|(?:async\s+)?(?:function|const)\s+handler\b|\{[^{}]*\bhandler\b)"
    r"|\bexports\.handler\s?="
)
# Cloudflare: export default { fetch(request, env) }, and onRequest in Pages Functions
_WORKER_FETCH = re.compile(
    r"\bfetch\s{0,9}(?::\s{0,9}(?:async\s{1,9})?(?:function\s{0,9})?)?\(\s{0,20}\w{1,40}\s?"
    r"(?::[^,()=]{0,60})?,\s{0,20}_?env\b|\bExportedHandler\b"
)
_PAGES_FUNCTION = re.compile(
    _AT_START
    + r"export\s+(?:async\s+)?(?:function|const)\s+onRequest(?:Get|Post|Put|Patch|Delete)?\b",
    re.M,
)
_WORKER_PACKAGES = {"wrangler", "@cloudflare/workers-types"}
# A server without a framework: Deno.serve, Bun.serve, or createServer of Node's http
_SERVE = re.compile(r"\b(?:Deno|Bun)\.serve\s?\(")
_CREATE_SERVER = re.compile(r"\bcreate(?:Secure)?Server\s?\(")
_NODE_HTTP = re.compile(
    r"(?:\bfrom|\brequire\(|\bimport\(?)\s?[\"'](?:node:)?(?:https?|http2)[\"']"
)


class _Doors:
    def __init__(self, repo: Repo) -> None:
        self.repo, self.routes, self.checks = repo, routes_of(repo), Checks(repo)
        self.data, tests = Data(self.checks), test_files(repo)
        self.paths = [path for path in repo.files if is_code(path) and path not in tests]
        self.unread: set[str] = set()  # files with doors that are not in the list
        # A package.json without packages, such as {"type": "module"}, starts no app of its own.
        self.apps = replace(repo, files={
            path: text for path, text in repo.files.items()
            if PurePosixPath(path).name != "package.json" or packages_in(text)
        })  # fmt: skip

    @cached_property
    def listed(self) -> list[Door]:
        found = [*self.next_app(), *self.servers(), *self.cloud(), *self.browser()]
        return list(dict.fromkeys(found))

    def door(
        self, name: str, kind: str, path: str, at: int, places: list[Place], *before: Proof,
        skip: tuple[Span, ...] = (),
    ) -> Door:  # fmt: skip
        """Judge the code in these places. `before`: checks that run before it."""
        own = [self.checks.wall(place, skip=skip) for place in places]
        does, personal, ruled = self.data.behind(places, skip)
        level = both(*before, *own)
        personal = personal or Pass.OWNER in own
        # A member of a team that the caller names: does the door only touch things of that team?
        team = for_team(level, lambda team: self._of_team(places, team, skip))
        personal = personal and opens(team) is opens(level) and others(team) == others(level)
        level = team
        line = parse(self.repo.files[path]).line(at)
        if ruled and level is Pass.ANYONE and does is not Does.READS:
            # The door is open, but the database has its own rules.
            level = because(Pass.WEAK, Why(Reason.SETTINGS, path, line))
        return _door(level, name, kind, does, path, line, personal and does != Does.SHOWS)

    def _of_team(
        self, places: list[Place], team: frozenset[str], skip: tuple[Span, ...]
    ) -> frozenset[str] | Pass:
        return team if self.data.of_team(places, team, skip) else Pass.ACCOUNT

    def browser_door(self, name: str, path: str, start: int, end: int, level: Proof) -> Door:
        """The visitor's own browser runs this page, so its checks only hide things."""
        source = parse(self.repo.files[path])
        found = _BROWSER_CHECK.search(source.code, start, end)
        if level is Pass.ANYONE and found:
            level = because(Pass.WEAK, Why(Reason.CHECK, path, source.line(found.start())))
        return _door(level, name, "page", Does.SHOWS, path, source.line(start))

    # --- Next.js ---

    def next_app(self) -> Iterator[Door]:
        for path in self.paths:
            # Any package can hold server actions that the Next.js app uses.
            if "use server" in self.repo.files[path]:
                yield from self._actions(path)
            folder = self._next_folder(path)
            if folder is None:
                continue
            place = _NEXT_FILE.match(path[len(folder) :])
            if place and "(." not in place[2]:
                is_app, file = place[1] == "app", place[3]
                parts = place[2].split("/") + [file] * (not is_app and file != "index")
                url = "/" + "/".join(p for p in parts if p and not p.startswith("("))
                if is_app and file == "route":
                    yield from self._handlers(folder, path, url)
                elif is_app and file == "page" or not is_app and not re.match(r"_|[45]\d\d$", file):
                    yield from self._page(folder, path, url, is_app)

    def _next_folder(self, path: str) -> str | None:
        """The folder of the Next.js app that this file is in, or None."""
        # Next.js serves all of its app/ and pages/, whatever package.json files are inside them.
        for parent in list(PurePosixPath(path).parents)[:30]:
            folder = "" if parent == PurePosixPath(".") else f"{parent}/"
            manifest = self.repo.files.get(f"{folder}package.json", "")
            if "next" in packages_in(manifest) and _NEXT_FILE.match(path[len(folder) :]):
                return folder
        folder, kind = app_of(self.apps, path)
        manifest = self.apps.files.get(f"{folder}package.json")
        is_next = manifest is None or "next" in packages_in(manifest)
        # A monorepo can name next only at the top, and react in the app's own folder.
        if not is_next and "react" in packages_in(manifest):
            is_next = any(
                "next" in packages_in(self.repo.files.get(str(parent / "package.json"), ""))
                for parent in list(PurePosixPath(folder).parents)[:30]
            )
        return folder if kind is Kind.OTHER and is_next else None

    def _page(self, folder: str, path: str, url: str, is_app: bool) -> Iterator[Door]:
        """A page, or a function in pages/api."""
        source, before = parse(self.repo.files[path]), [self._middleware(folder, url)]
        places = [(path, *place) for place in default_export(source)]
        passed = None if places else _export_lists(source).get("default")
        if passed:  # export { default } from "./x", export { Page as default }
            places = self._exported(path, passed[1], passed[2])
        if not places:
            # Each page in app/ has a default export. In pages/ a file can also be a helper.
            if passed or is_app and "export" in source.bare:
                self.unread.add(path)
            return
        shown = places[0]
        at = places[0][1] if places[0][0] == path else 0
        if re.match(r"/api(?:/|$)", url) and not is_app:
            for method, skip in _by_method(source, places[0][1:]):
                name = f"{method} {url}".strip()
                yield self.door(name, "address", path, at, places, *before, skip=skip)
            return
        if is_app:
            before.append(self._layouts(path))
        else:  # the page itself runs in the browser too
            server = source.by_name.get("getServerSideProps")
            places = [(path, server.start, server.end)] if server else []
        if places and not source.is_client:
            yield self.door(url, "page", path, at, places, *before)
        else:
            yield self.browser_door(url, *shown, both(*before))

    def _handlers(self, folder: str, path: str, url: str) -> Iterator[Door]:
        """GET, POST... in a route.ts"""
        source, before = parse(self.repo.files[path]), self._middleware(folder, url)
        found = {p.name: (p.start, p.name, None) for p in source.pieces if p.exported}
        found.update(_export_lists(source))
        listed = set()
        for method in _METHODS:
            if method in found:
                listed.add(method)
                at, name, origin = found[method]
                places = self._exported(path, name, origin)
                origin = origin or source.imports.get(name, ("", ""))[1]
                is_lost = not places and origin.startswith((".", "@/", "~/"))
                lost = Why(Reason.MISSING, path, source.line(at), name)  # BREAK can't find the file
                unknown = because(Pass.WEAK, lost) if is_lost else Pass.ANYONE
                yield self.door(f"{method} {url}", "address", path, at, places, before, unknown)
            else:
                file, name = exported_by(self.repo, path, method)  # export * from "./x"
                if file != path:
                    listed.add(method)
                    places = self.checks.declared(file, name)[:1]
                    yield self.door(f"{method} {url}", "address", path, 0, places, before)
        declared = set(_DECLARES_METHOD.findall(source.bare))
        passed = [m[1] for m in _EXPORTS_ALL.finditer(source.code)]
        lost = any(not imported_file(self.repo, path, origin) for origin in passed)
        if declared - listed or lost or passed and not listed:
            self.unread.add(path)

    def _exported(self, path: str, name: str, origin: str | None) -> list[Place]:
        """The code of an export, also if this file only passes it on from another one."""
        if not origin:
            return self._with_named(self.checks.declared(path, name)[:1])
        file = imported_file(self.repo, path, origin)
        if not file:
            return []
        if name == "default":
            return [(file, *place) for place in default_export(parse(self.repo.files[file]))]
        return self.checks.declared(*exported_by(self.repo, file, name))[:1]

    def _with_named(self, places: list[Place]) -> list[Place]:
        """`export const POST = withUser(savePost)`: savePost is part of the door too."""
        found = list(places)
        for path, start, end in places:
            text = parse(self.repo.files[path]).bare[start:end]
            if not re.search(r"=>|\bfunction\b", text):
                for name in re.findall(r"[(,=]\s*(\w+)\s*(?=[,);\n]|$)", text):
                    declared = find_declaration(self.repo, path, name)
                    if declared and _is_function(self, *declared):
                        found.append((declared[0], declared[1].start, declared[1].end))
        return found

    def _actions(self, path: str) -> Iterator[Door]:
        """Server actions: anyone can call them, also without opening the page."""
        source = parse(self.repo.files[path])
        if source.is_server_actions:
            yield from self._exported_actions(path, source)
            return
        inline = list(islice(INLINE_ACTION.finditer(source.code), _MAX_ACTIONS + 1))
        # A "use server" that isn't one of these, or too many of them: some are not listed.
        ends = {match.end() for match in inline}
        written = (m for m in _DIRECTIVE.finditer(source.code) if source.bare[m.start(1)] == m[1])
        if len(inline) > _MAX_ACTIONS or any(m.end() not in ends for m in written):
            self.unread.add(path)
        read = 0
        for match in inline[:_MAX_ACTIONS]:
            start, end = match.start(), source.pairs.get(match.start(2), match.end())
            # Actions written inside each other would be read again and again, for hours.
            read += end - start
            if read > MAX_FILE_BYTES:
                self.unread.add(path)
                return
            named = _ACTION_NAME.search(source.bare[max(start - 150, 0) : start])
            name = named[1] or named[2] if named else f"form in {PurePosixPath(path).name}"
            yield self.door(name, "action", path, start, [(path, start, end)])

    def _exported_actions(self, path: str, source: Source) -> Iterator[Door]:
        """The actions of a file that starts with "use server": all that it exports."""
        lists = _export_lists(source)
        if named := _DEFAULT_IMPORTED.search(source.bare):
            lists["default"] = named.start(), named[1], None
        for new, (at, name, origin) in lists.items():
            if not origin and name in source.imports:  # import { a } from "./x"; export { a }
                lists[new] = at, *source.imports[name]
        listed = {name for _, name, origin in lists.values() if not origin}
        default = set(default_export(source))  # export default save
        for piece in source.pieces:
            is_default = (piece.start, piece.end) in default
            is_exported = piece.exported or piece.name in listed or is_default
            if is_exported and _is_function(self, path, piece):
                name = piece.name or PurePosixPath(path).stem
                places = self._with_named([(path, piece.start, piece.end)])
                yield self.door(name, "action", path, piece.start, places)
        passed = [(new, *found) for new, found in lists.items() if found[2]]  # ... from "./x"
        if len(passed) > _MAX_ACTIONS or _EXPORTS_ALL.search(source.code):
            self.unread.add(path)
        read = 0  # one long function under many names would be read again and again
        for new, at, name, origin in passed[:_MAX_ACTIONS]:
            places = self._exported(path, name, origin)
            read += sum(end - start for _, start, end in places)
            if places and read <= MAX_FILE_BYTES:
                yield self.door(new, "action", path, at, places)
            else:
                self.unread.add(path)

    def _layouts(self, path: str) -> Proof:
        """The strictest check in the layouts above a page in app/."""
        found = [Pass.ANYONE]
        for parent in list(PurePosixPath(path).parents)[:30]:
            for layout in (str(parent / f"layout.{ending}") for ending in ("tsx", "jsx", "js")):
                source = parse(self.repo.files.get(layout, ""))
                if not source.is_client:
                    found += [self.checks.wall((layout, *p)) for p in default_export(source)]
        return both(*found)

    def _middleware(self, folder: str, url: str) -> Proof:
        """What middleware.ts (or proxy.ts) asks of the visitors of this address."""
        path = next((folder + n for n in _MIDDLEWARE if folder + n in self.repo.files), None)
        source, sometimes = parse(self.repo.files.get(path, "")), None
        if config := _MATCHER.search(source.code):
            opener = source.bare.find("[", config.end(), config.end() + 5)
            stop = source.pairs.get(opener) or source.statement_end(config.end())
            urls = {url, re.sub(r"^/\[[^/]*\]", "", url) or "/"}
            texts = _TEXT.findall(source.code[config.end() : stop])
            covers = {matcher_covers(text, u) for text in texts for u in urls}
            why = Why(Reason.ADDRESS, path, source.line(config.start()))
            if re.search(r"\b(?:has|missing)\s*:", source.bare[config.end() : stop]):
                sometimes = why  # only for requests with (or without) some header
            if texts and True not in covers:
                return because(Pass.WEAK, why) if None in covers else Pass.ANYONE
        places = [(p.start, p.end) for p in source.pieces if p.name in ("middleware", "proxy")]
        found = [self.checks.wall((path, *place), "guard", Visit(url, url, next=True))
                 for place in dict.fromkeys(places + default_export(source))]  # fmt: skip
        level = both(*found)
        if sometimes and level:
            return at_most_weak(level, sometimes)
        by_auth = re.search(r"next-auth/middleware|\bauth as |= auth;", source.code)
        if level is Pass.ANYONE and by_auth and "redirect(" not in source.code:
            # next-auth decides, with settings in another file.
            return because(Pass.WEAK, Why(Reason.SETTINGS, path, source.line(by_auth.start())))
        return level

    # --- Express, Hono, Fastify, and the server routes and functions of TanStack Start ---

    def servers(self) -> Iterator[Door]:
        # Also in a Vite app: its server.js often lies next to the pages.
        paths = set(self.paths)
        for route in self.routes.all:
            if route.path in paths and route.url and route.address_known:
                yield self._route(route)
        for path in self.paths:
            if "createServerFn" in self.repo.files[path]:
                source = parse(self.repo.files[path])
                for piece in source.pieces:
                    span = piece.start, piece.end
                    if piece.name and re.search(r"=\s*createServerFn\b", source.bare[slice(*span)]):
                        yield self.door(piece.name, "action", path, piece.start, [(path, *span)])

    def _route(self, route: Route) -> Door:
        method = route.method if route.method in _METHODS else ""
        seen = route.seen or [None] * len(route.guards)
        guards = [
            self.checks.guard(*guard, Visit(route.url, address, method))
            for guard, address in zip(route.guards, seen, strict=True)
        ]
        name = f"{route.method.replace('ALL', 'ANY')} {route.url}"
        places = [(file, piece.start, piece.end) for file, piece in route.handlers[:1]]
        text = parse(self.repo.files[route.path]).bare[slice(*route.handler)].strip()
        if not places and re.fullmatch(r"[\w.]+", text):
            # BREAK can't find the handler, so it can't see its checks.
            line = parse(self.repo.files[route.path]).line(route.handler[0])
            why = Why(Reason.MISSING, route.path, line, text.rpartition(".")[2])
            guards.append(because(Pass.WEAK, why))
        return self.door(name, "address", route.path, route.start, places, *guards)

    # --- Functions in the cloud ---

    def cloud(self) -> Iterator[Door]:
        routed = {route.path for route in self.routes.all}  # its routes are the doors
        for path in self.paths:
            edge = _EDGE.search(path)
            if path in routed or not (edge or "firebase-functions" in self.repo.files[path]):
                continue
            source = parse(self.repo.files[path])
            if edge:
                served = _SERVES.search(source.bare)
                spans = default_export(source)
                if served:
                    spans = [(served.start(), source.pairs.get(served.end(), served.end()) + 1)]
                at, places = spans[0][0] if spans else 0, [(path, *span) for span in spans]
                places = self._with_named(places)
                yield self.door(f"/functions/v1/{edge[1]}", "address", path, at, places)
            for match in _FIREBASE.finditer(source.bare):
                piece = next(p for p in source.pieces if p.start <= match.start() < p.end)
                places = self._with_named([(path, piece.start, piece.end)])
                yield self.door(match[1] or match[2], "address", path, match.start(), places)

    # --- Pages that run in the browser ---

    def browser(self) -> Iterator[Door]:
        """React Router and TanStack Router. Their pages can't protect anything: the tables can."""
        guarded, files = set(), []
        for path in self.paths:
            text, (folder, kind) = self.repo.files[path], app_of(self.apps, path)
            if kind is not Kind.OTHER and (route := _FILE_ROUTE.search(text)):
                files.append((path, folder, route[1]))
                if _BROWSER_CHECK.search(text):
                    guarded.add((folder, route[1]))
            elif kind is Kind.BROWSER and re.search(r"<Route\b|\bpath\s?:", text):
                yield from self._router(path)
        for path, folder, address in files:  # /_authed/admin is /admin, below the layout _authed
            source = parse(self.repo.files[path])
            component, parts = _COMPONENT.search(source.code), address.rstrip("/").split("/")
            if not component or parts[-1].startswith("_"):
                continue
            above = {(folder, "/".join(parts[:n])) for n in range(1, len(parts))}
            url = "/" + "/".join(p.rstrip("_") for p in parts if p and p[0] not in "_(")
            shown = source.by_name.get(component[1])
            start = shown.start if shown else component.start()
            why = Why(Reason.CHECK, path, source.line(start))
            is_guarded = guarded & {*above, (folder, address)}
            level = because(Pass.WEAK, why) if is_guarded else Pass.ANYONE
            yield self.browser_door(url, path, start, start, level)

    def _router(self, path: str) -> Iterator[Door]:
        """<Route path="/x" element={<Guard><X /></Guard>} /> or { path: "/x", element: ... }"""
        source = parse(self.repo.files[path])
        above: list[tuple[str, bool]] = []  # the address and guard of each <Route> around this one
        if next(islice(_ROUTE_START.finditer(source.bare), _MAX_PAGES, None), None):
            self.unread.add(path)
        for start, head, nested in _routes_in(source):
            if head == "<Route":  # the end of the tag is too far away to be read
                self.unread.add(path)
            if not head:
                above = above[:-1]
                continue
            address, names = (
                _ROUTE_PATH.search(head),
                [m[1] or m[2] for m in _ELEMENT.finditer(head)],
            )
            url, guarded = above[-1] if above else ("", False)
            guarded = guarded or bool(
                re.search(r"(?i)protect|private|require|guard|auth", " ".join(names))
            )
            if address:
                url = (
                    address[1]
                    if address[1].startswith("/")
                    else f"{url.removesuffix('/*')}/{address[1]}"
                )
            if nested:
                above.append((url, guarded))
            pages = [name for name in names if name != "Route"]
            if address and pages and pages[-1] != "Navigate":
                place = self._component(path, pages[-1]) or (path, start, start)
                why = Why(Reason.CHECK, path, source.line(start))
                level = because(Pass.WEAK, why) if guarded else Pass.ANYONE
                yield self.browser_door("/" + url.strip("/"), *place, level)

    def _component(self, path: str, name: str) -> Place | None:
        """Where the page is, also behind lazy(() => import("./Admin"))."""
        for file, start, end in self.checks.declared(path, name)[:1]:
            lazy = _LAZY.search(parse(self.repo.files[file]).code, start, end)
            target = imported_file(self.repo, file, lazy[1]) if lazy else None
            shown = default_export(parse(self.repo.files[target])) if target else []
            return (target, *shown[0]) if shown else (file, start, end)
        return None


def _door(
    level: Proof, name: str, kind: str, does: Does, path: str, line: int, personal: bool = False
) -> Door:
    """If it is not sure who can open the door, then also what BREAK does know, and why it stops."""
    who = opens(level)
    if who is not Opens.UNSURE:
        return Door(name, kind, who, does, path, line, personal)
    level = because(level, Why(Reason.CHECK, path, line))
    for_others = others(level)
    otherwise = None if for_others is None else least(for_others)
    return Door(
        name, kind, who, does, path, line, personal, least(level), reasons(level), otherwise
    )


def _export_lists(source: Source) -> dict[str, tuple[int, str, str | None]]:
    """Each name in `export { a as b }`: b -> (where, a, the other file, if it has `from`)."""
    found = {}
    for match in _EXPORTED.finditer(source.code):
        for part in match[1].split(","):
            words = re.findall(r"\w+", part)
            if words and not (words[0] == "type" and words[1:]):
                found[words[-1]] = match.start(), words[0], match[2]
    return found


def _is_function(doors: _Doors, path: str, piece) -> bool:
    text = parse(doors.repo.files[path]).bare[piece.start : piece.end]
    is_type = re.match(r"(?:export\s+)?(?:type|interface|enum)\b", text)
    return bool(_FUNCTION.search(text)) and not is_type


def _by_method(source: Source, place: Span) -> list[tuple[str, tuple[Span, ...]]]:
    """(the method, the parts of the function that are for other methods)"""
    cases = [(m[1], m.start()) for m in _METHOD_CASE.finditer(source.code, *place)]
    owned = [(a[0], (a[1], b[1])) for a, b in pairwise([*cases, ("", place[1])]) if a[0]]
    for match in _METHOD_IF.finditer(source.code, *place):
        owned.append((match[1], (match.start(2), source.pairs.get(match.start(2), match.end()))))
    methods = dict.fromkeys(method for method, _ in owned)
    methods = methods or dict.fromkeys(_ONLY_METHOD.findall(source.code[slice(*place)])) or [""]
    return [(m, tuple(span for method, span in owned if method != m)) for m in methods]


def _routes_in(source: Source) -> Iterator[tuple[int, str, bool]]:
    """(start, its own code, are there routes inside it) of each route. No code: </Route>"""
    for match in islice(_ROUTE_START.finditer(source.bare), _MAX_PAGES):
        at, limit = match.end(), match.end() + 5000
        if match[0] == "</Route>":
            yield match.start(), "", False
        elif match[0] == "<Route":
            while (step := _TAG_END.search(source.bare, at, limit)) and step[0] == "{":
                at = source.pairs.get(step.start(), step.start()) + 1
            head = source.code[match.start() : step.end()] if step else "<Route"
            yield match.start(), head, not head.endswith("/>")
        else:  # { path: "/x", element: <X />, children: [...] }
            end = min(source.pairs.get(match.start(), at), limit)
            yield match.start(), source.code[match.start() : end].partition("children")[0], False


_last: list[_Doors] = []


def _doors_of(repo: Repo) -> _Doors:
    if not _last or _last[0].repo is not repo:
        _last[:] = [_Doors(repo)]
    return _last[0]


def check(repo: Repo) -> list[Door]:
    if not any(map(is_code, repo.files)):
        return []
    return _doors_of(repo).listed


def _vercel_functions(doors: _Doors) -> int:
    """How many public functions in a top-level api/ folder are missing from the list."""
    folders = [  # with a package.json, and those whose package.json asks for packages
        {p.rpartition("/")[0] for p in files if PurePosixPath(p).name == "package.json"}
        for files in (doors.repo.files, doors.apps.files)
    ]
    projects, separate = folders[0] | {""}, folders[1] | {""}
    found = []
    for path in doors.paths:
        parts = path.split("/")
        # <project>/api/... An api/ with its own packages is a separate server, not this.
        inside = next(
            (parts[n + 1 :] for n, part in enumerate(parts[:30]) if part == "api"
             and "/".join(parts[:n]) in projects and "/".join(parts[: n + 1]) not in separate),
            [],
        )  # fmt: skip
        if not inside or any(name.startswith(("_", ".")) for name in inside):
            continue  # not in api/, or Vercel leaves it out
        if not path.endswith((".js", ".mjs", ".ts", ".tsx")) or path.endswith(".d.ts"):
            continue
        if not is_test_code(path) and _HANDLER.search(parse(doors.repo.files[path]).bare):
            found.append(path)
    return _not_listed(doors, found)


def _other_servers(doors: _Doors) -> int:
    """How many files answer requests in a way that BREAK doesn't read, and list no route."""
    manifests = (p for p in doors.repo.files if PurePosixPath(p).name == "package.json")
    wrangler = any(_WORKER_PACKAGES & packages_in(doors.repo.files[p]) for p in manifests)
    found, own = [], 0
    for path in doors.paths:
        # supabase/functions is listed already. Tools for developers are not part of the app.
        if "supabase/functions/" in path or is_test_code(path) or _TOOL.search(path):
            continue
        if path.endswith(".d.ts"):
            continue
        source = parse(doors.repo.files[path])
        netlify = _NETLIFY.search(path) and _NETLIFY_HANDLER.search(source.bare)
        worker = "export default" in source.bare and (
            _WORKER_FETCH.search(source.bare) or wrangler and "fetch" in source.bare
        )
        server = _SERVE.search(source.bare) or (
            _CREATE_SERVER.search(source.bare) and _NODE_HTTP.search(source.code)
        )
        if worker and "pathname" in source.code:
            own += 1  # it answers some addresses itself, whatever it passes on
        elif netlify or worker or server or _PAGES_FUNCTION.search(source.bare):
            found.append(path)
    return own + _not_listed(doors, found)


def _not_listed(doors: _Doors, paths: list[str]) -> int:
    """How many of these files lead to no route that is in the list."""
    routed = {route.path for route in doors.routes.all}
    # Following imports costs time, so only for the first files of a huge repo.
    return sum(n >= 200 or not _leads_to(doors.repo, path, routed) for n, path in enumerate(paths))


def _leads_to(repo: Repo, path: str, routed: set[str]) -> bool:
    """Does this file have listed routes, or load a server that has them? Two imports deep."""
    files = [path]
    for _ in range(3):
        if not routed.isdisjoint(files):
            return True
        files = [
            found
            for file in files[:10]
            for match in islice(_LOADS.finditer(parse(repo.files[file]).code), 20)
            if (found := imported_file(repo, file, match[1]))
        ]
    return False


def not_checked(repo: Repo) -> list[str]:
    """Doors that are missing from the list, so that the owner doesn't think it is complete."""
    if not any(map(is_code, repo.files)):
        return []
    doors, notes = _doors_of(repo), []
    _ = doors.listed  # reading the doors finds what can't be read
    lost = sum(n for path, n in doors.routes.not_followed().items() if path in doors.paths)
    # not_followed() leaves out staff routes. Without an address they are still not in the list.
    lost += sum(
        not route.address_known
        and route.path in doors.paths
        and doors.routes.guard_level(route) is Level.ADMIN
        for route in doors.routes.all
    )
    if lost:
        notes.append(
            f"ONLY PARTLY CHECKED: {lost} route(s) whose address or code BREAK can't find, "
            "or there are too many"
        )
    if doors.unread:
        notes.append(
            "ONLY PARTLY CHECKED: BREAK could not read every page, route or action in "
            f"{len(doors.unread)} file(s), so some are not in this list"
        )
    if any("initTRPC" in repo.files[path] for path in doors.paths):
        notes.append("NOT CHECKED: the procedures of tRPC are not in this list")
    if any(
        re.search(r"(?m)^[ \t]*type\s+Mutation\b|\btypeDefs\b", repo.files[p]) for p in doors.paths
    ):
        notes.append("NOT CHECKED: GraphQL queries and mutations are not in this list")
    return notes + other_gaps(repo)


def other_gaps(repo: Repo) -> list[str]:
    """The ways into an app that BREAK knows about but doesn't read. `doors` doesn't list them,
    and `scan` doesn't check who can use them, so both say so."""
    if not any(map(is_code, repo.files)):
        return []
    doors, notes = _doors_of(repo), []
    if found := _other_servers(doors):
        notes.append(
            f"NOT CHECKED: {found} file(s) answer requests without a framework that BREAK reads, "
            "such as a Netlify function, a Cloudflare Worker or a plain http server"
        )
    if found := _vercel_functions(doors):
        notes.append(
            f"NOT CHECKED: {found} file(s) in api/ are not listed or checked. "
            "On Vercel, anyone can call them"
        )
    manifests = [text for path, text in repo.files.items() if path.endswith("package.json")]
    if any(_OTHERS & packages_in(text) for text in manifests):
        notes.append(
            "NOT CHECKED: pages of Remix, React Router's framework, SvelteKit, Nuxt, Astro"
        )
    return notes
