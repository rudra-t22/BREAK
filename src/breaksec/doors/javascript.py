"""The doors of JavaScript and TypeScript apps.

Next.js (pages, route handlers, server actions, pages/api), Express, Hono, Fastify, TanStack Start,
Supabase edge functions, Firebase functions, and the pages of apps that run in the browser.
`_js_checks.py` finds out who gets through, `_js_data.py` what is behind the door.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice, pairwise
from pathlib import PurePosixPath

from breaksec.app_code import test_files
from breaksec.checks.auth._app_kind import Kind, app_of, packages_in
from breaksec.checks.auth._browser_pages import _ELEMENT, _LAZY, _ROUTE_PATH
from breaksec.checks.auth._routes import Route, routes_of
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
from breaksec.doors._js_checks import Checks, Pass, Place
from breaksec.doors._js_code import Span
from breaksec.doors._js_data import Data
from breaksec.models import Repo
from breaksec.safety import is_test_code

_OPENS = {
    Pass.ANYONE: Opens.EVERYONE,
    Pass.WEAK: Opens.UNSURE,
    Pass.ACCOUNT: Opens.ACCOUNT,
    Pass.UNKNOWN: Opens.UNSURE,
    Pass.OWNER: Opens.ACCOUNT,
    Pass.CERTAIN: Opens.CERTAIN,
}
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_NEXT_FILE = re.compile(r"(?:src/)?(app|pages)/((?:[^@]*/)?)([^/@]+)\.(?:tsx|ts|jsx|js|mjs|mdx)$")
_MIDDLEWARE = [f"{a}{b}.{c}" for a in ("", "src/") for b in ("middleware", "proxy")
               for c in ("ts", "js", "mjs")]  # fmt: skip
# export { GET, POST } from "./x", export { handler as GET }, export const { GET } = handlers
_EXPORTED = re.compile(
    r"^export\s+(?:const\s+)?\{([^{}]{1,500})\}(?:\s*from\s*[\"']([^\"'\n]{1,300}))?", re.M
)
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
    r"^(?:export\s+const\s+(\w{1,80})|(?:module\.)?exports\.(\w{1,80}))\s?=\s?"
    r"(?=[^;=]{0,400}?\bon(?:Call|Request)(?:<[^<>()]{0,100}>)?\()", re.M,
)  # fmt: skip
_OTHERS = {"@remix-run/react", "@react-router/dev", "@sveltejs/kit", "nuxt", "astro"}
_MAX = 3_000  # doors of one kind; only matters in hostile repos
# Vercel makes a public function of each such file in api/. A helper without one of these exports
# can't answer: export default, module.exports, export function GET, export { handler as POST }
_METHOD = f"(?:{'|'.join((*_METHODS, 'HEAD', 'OPTIONS'))})"
_HANDLER = re.compile(
    r"^[ \t]{0,20}(?:export\s+default\b(?!\s+(?:interface|type)\b)"
    rf"|(?:module\.)?exports(?:\.(?:default|{_METHOD}))?\s?=(?!\s{{0,20}}\{{)"
    rf"|export\s+(?:async\s+)?(?:function|const)\s+{_METHOD}\b"
    rf"|export\s+(?:const\s+)?\{{(?=[^{{}}]{{0,500}}?\b(?:default|{_METHOD})\b))",
    re.M,
)
_LOADS = re.compile(r"(?:\bfrom|\brequire\(|\bimport\(?)\s?[\"']([^\"'\n]{1,300})[\"']")


class _Doors:
    def __init__(self, repo: Repo) -> None:
        self.repo, self.routes, self.checks = repo, routes_of(repo), Checks(repo)
        self.data, tests = Data(self.checks), test_files(repo)
        self.paths = [path for path in repo.files if is_code(path) and path not in tests]

    def door(
        self, name: str, kind: str, path: str, at: int, places: list[Place], *others: Pass,
        skip: tuple[Span, ...] = (),
    ) -> Door:  # fmt: skip
        """Judge the code in these places. `others`: checks that run before it."""
        own = [self.checks.wall(place, skip=skip) for place in places]
        does, personal, ruled = self.data.behind(places, skip)
        level = max([*own, *others], default=Pass.ANYONE)
        personal = personal or Pass.OWNER in own
        if ruled and level is Pass.ANYONE and does is not Does.READS:
            level = Pass.WEAK  # the door is open, but the database has its own rules
        line = parse(self.repo.files[path]).line(at)
        return Door(name, kind, _OPENS[level], does, path, line, personal and does != Does.SHOWS)

    def browser_door(self, name: str, path: str, start: int, end: int, level: Pass) -> Door:
        """The visitor's own browser runs this page, so its checks only hide things."""
        source = parse(self.repo.files[path])
        if level is Pass.ANYONE and _BROWSER_CHECK.search(source.code, start, end):
            level = Pass.WEAK
        return Door(name, "page", _OPENS[level], Does.SHOWS, path, source.line(start))

    # --- Next.js ---

    def next_app(self) -> Iterator[Door]:
        for path in self.paths:
            folder, kind = app_of(self.repo, path)
            manifest = self.repo.files.get(f"{folder}package.json")
            if kind is not Kind.OTHER or manifest and "next" not in packages_in(manifest):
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
            if "use server" in self.repo.files[path]:
                yield from self._actions(path)

    def _page(self, folder: str, path: str, url: str, is_app: bool) -> Iterator[Door]:
        """A page, or a function in pages/api."""
        source, before = parse(self.repo.files[path]), [self._middleware(folder, url)]
        places = [(path, *place) for place in default_export(source)]
        if passed := _EXPORTED.search(source.code) if not places else None:
            places = self._exported(path, "default", passed[2])  # export { default } from "./x"
        if not places:
            return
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
            yield self.browser_door(url, path, *default_export(source)[0], max(before))

    def _handlers(self, folder: str, path: str, url: str) -> Iterator[Door]:
        """GET, POST... in a route.ts"""
        source, before = parse(self.repo.files[path]), self._middleware(folder, url)
        found = {p.name: (p.start, p.name, None) for p in source.pieces if p.exported}
        for match in _EXPORTED.finditer(source.code):
            for part in match[1].split(","):
                if words := re.findall(r"\w+", part):
                    found[words[-1]] = match.start(), words[0], match[2]
        for method in _METHODS:
            if method in found:
                at, name, origin = found[method]
                places = self._exported(path, name, origin)
                origin = origin or source.imports.get(name, ("", ""))[1]
                is_lost = not places and origin.startswith((".", "@/", "~/"))
                unknown = Pass.WEAK if is_lost else Pass.ANYONE  # a file that BREAK can't find
                yield self.door(f"{method} {url}", "address", path, at, places, before, unknown)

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
            listed = " ".join(m[1] for m in _EXPORTED.finditer(source.code) if not m[2])
            for piece in source.pieces:
                is_exported = piece.exported or piece.name in re.findall(r"\w+", listed)
                if is_exported and _is_function(self, path, piece):
                    name = piece.name or PurePosixPath(path).stem
                    places = self._with_named([(path, piece.start, piece.end)])
                    yield self.door(name, "action", path, piece.start, places)
            return
        for match in islice(INLINE_ACTION.finditer(source.code), 100):
            start, end = match.start(), source.pairs.get(match.start(2), match.end())
            named = _ACTION_NAME.search(source.bare[max(start - 150, 0) : start])
            name = named[1] or named[2] if named else f"form in {PurePosixPath(path).name}"
            yield self.door(name, "action", path, start, [(path, start, end)])

    def _layouts(self, path: str) -> Pass:
        """The strictest check in the layouts above a page in app/."""
        found = [Pass.ANYONE]
        for parent in list(PurePosixPath(path).parents)[:30]:
            for layout in (str(parent / f"layout.{ending}") for ending in ("tsx", "jsx", "js")):
                source = parse(self.repo.files.get(layout, ""))
                if not source.is_client:
                    found += [self.checks.wall((layout, *p)) for p in default_export(source)]
        return max(found)

    def _middleware(self, folder: str, url: str) -> Pass:
        """What middleware.ts (or proxy.ts) asks of the visitors of this address."""
        path = next((folder + n for n in _MIDDLEWARE if folder + n in self.repo.files), None)
        source = parse(self.repo.files.get(path, ""))
        if config := _MATCHER.search(source.code):
            opener = source.bare.find("[", config.end(), config.end() + 5)
            stop = source.pairs.get(opener) or source.statement_end(config.end())
            urls = {url, re.sub(r"^/\[[^/]*\]", "", url) or "/"}
            texts = _TEXT.findall(source.code[config.end() : stop])
            covers = {matcher_covers(text, u) for text in texts for u in urls}
            if texts and True not in covers:
                return Pass.WEAK if None in covers else Pass.ANYONE
        places = [(p.start, p.end) for p in source.pieces if p.name in ("middleware", "proxy")]
        found = [self.checks.wall((path, *place), "guard", url)
                 for place in dict.fromkeys(places + default_export(source))]  # fmt: skip
        level = max(found, default=Pass.ANYONE)
        by_auth = re.search(r"next-auth/middleware|\bauth as |= auth;", source.code)
        if level is Pass.ANYONE and by_auth and "redirect(" not in source.code:
            return Pass.WEAK  # next-auth decides, with settings in another file
        return level

    # --- Express, Hono, Fastify, and the server routes and functions of TanStack Start ---

    def servers(self) -> Iterator[Door]:
        for route in self.routes.all[:_MAX]:
            if route.path in self.paths and route.url and route.address_known:
                if app_of(self.repo, route.path)[1] is not Kind.BROWSER:
                    yield self._route(route)
        for path in self.paths:
            if "createServerFn" in self.repo.files[path]:
                source = parse(self.repo.files[path])
                for piece in source.pieces:
                    span = piece.start, piece.end
                    if piece.name and re.search(r"=\s*createServerFn\b", source.bare[slice(*span)]):
                        yield self.door(piece.name, "action", path, piece.start, [(path, *span)])

    def _route(self, route: Route) -> Door:
        guards = [self.checks.guard(*guard) for guard in route.guards]
        name = f"{route.method.replace('ALL', 'ANY')} {route.url}"
        places = [(file, piece.start, piece.end) for file, piece in route.handlers[:1]]
        text = parse(self.repo.files[route.path]).bare[slice(*route.handler)].strip()
        if not places and re.fullmatch(r"[\w.]+", text):
            guards.append(Pass.WEAK)  # BREAK can't find the handler, so it can't see its checks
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
            text, (folder, kind) = self.repo.files[path], app_of(self.repo, path)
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
            level = Pass.WEAK if guarded & {*above, (folder, address)} else Pass.ANYONE
            yield self.browser_door(url, path, start, start, level)

    def _router(self, path: str) -> Iterator[Door]:
        """<Route path="/x" element={<Guard><X /></Guard>} /> or { path: "/x", element: ... }"""
        source = parse(self.repo.files[path])
        above: list[tuple[str, bool]] = []  # the address and guard of each <Route> around this one
        for start, head, nested in _routes_in(source):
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
                level = Pass.WEAK if guarded else Pass.ANYONE
                yield self.browser_door("/" + url.strip("/"), *place, level)

    def _component(self, path: str, name: str) -> Place | None:
        """Where the page is, also behind lazy(() => import("./Admin"))."""
        for file, start, end in self.checks.declared(path, name)[:1]:
            lazy = _LAZY.search(parse(self.repo.files[file]).code, start, end)
            target = imported_file(self.repo, file, lazy[1]) if lazy else None
            shown = default_export(parse(self.repo.files[target])) if target else []
            return (target, *shown[0]) if shown else (file, start, end)
        return None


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
    for match in islice(_ROUTE_START.finditer(source.bare), 2_000):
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
    doors = _doors_of(repo)
    return list(
        dict.fromkeys([*doors.next_app(), *doors.servers(), *doors.cloud(), *doors.browser()])
    )


def _vercel_functions(doors: _Doors) -> int:
    """How many public functions in a top-level api/ folder are missing from the list."""
    manifests = (p for p in doors.repo.files if PurePosixPath(p).name == "package.json")
    projects = {p.rpartition("/")[0] for p in manifests} | {""}
    routed = {route.path for route in doors.routes.all}
    count = 0
    for path in doors.paths:
        parts = path.split("/")
        # <project>/api/... An api/ with its own package.json is a separate server, not this.
        inside = next(
            (parts[n + 1 :] for n, part in enumerate(parts[:30]) if part == "api"
             and "/".join(parts[:n]) in projects and "/".join(parts[: n + 1]) not in projects),
            [],
        )  # fmt: skip
        if not inside or any(name.startswith(("_", ".")) for name in inside):
            continue  # not in api/, or Vercel leaves it out
        if not path.endswith((".js", ".mjs", ".ts", ".tsx")) or path.endswith(".d.ts"):
            continue
        if is_test_code(path) or not _HANDLER.search(parse(doors.repo.files[path]).bare):
            continue
        # Following imports costs time, so only for the first files of a huge repo
        count += count >= 200 or not _leads_to(doors.repo, path, routed)
    return count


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
    if lost := sum(n for path, n in doors.routes.not_followed().items() if path in doors.paths):
        notes.append(f"ONLY PARTLY CHECKED: {lost} route(s) whose address or code BREAK can't find")
    if found := _vercel_functions(doors):
        notes.append(
            f"NOT CHECKED: {found} file(s) in api/ are not in this list. "
            "On Vercel, anyone can call them"
        )
    if any("initTRPC" in repo.files[path] for path in doors.paths):
        notes.append("NOT CHECKED: the procedures of tRPC are not in this list")
    if any(
        re.search(r"(?m)^\s*type\s+Mutation\b|\btypeDefs\b", repo.files[p]) for p in doors.paths
    ):
        notes.append("NOT CHECKED: GraphQL queries and mutations are not in this list")
    manifests = [text for path, text in repo.files.items() if path.endswith("package.json")]
    if any(_OTHERS & packages_in(text) for text in manifests):
        notes.append(
            "NOT CHECKED: pages of Remix, React Router's framework, SvelteKit, Nuxt, Astro"
        )
    return notes
