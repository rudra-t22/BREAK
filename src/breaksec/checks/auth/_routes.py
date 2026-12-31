"""Find the routes of Express, Hono, Fastify and TanStack Start.

Next.js finds a handler by its file name. These servers have lines such as
`app.get("/api/notes/:id", requireLogin, handler)` instead. This file turns each of them into a
`Route`: the method, the full path, what runs before the handler, and where the handler is.
What runs before it can also stand in an earlier `app.use(...)`, or in the file that mounts the
router: `app.use("/admin", requireAdmin, adminRouter)`. TanStack Start has the address and the
handlers in one call: `createFileRoute("/api/x")({ server: { handlers: { POST: ... } } })`.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterable, Iterator
from functools import cached_property, lru_cache
from itertools import chain, islice
from typing import NamedTuple

from breaksec.app_code import test_files
from breaksec.checks.auth._app_kind import (
    Kind,
    app_of,
    is_admin_path,
    is_staff_area,
    packages_in,
)
from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import (
    Piece,
    Source,
    default_export,
    exported_by,
    find_declaration,
    imported_file,
    is_code,
    parse,
)
from breaksec.models import Repo

# express(), express.Router(), new Hono<Env>(), Fastify({ logger: true })
_CREATOR = (
    r"(?:await\s)?(?:express\(|(?:express\.)?Router\(|PromiseRouter\(|new\s(?:\w{1,20})?Hono\b"
    r"[^(=]{0,200}\(|[fF]astify\(|require\([^()\n]{1,40}\)(?:\.Router)?\()"
)
# const app = ..., app = ..., this.app = ..., and a class field: private app = ...
# Without a name: export default new Hono().get(...). It is called "default" here.
_CREATED = re.compile(
    r"(?:(?:(?<![\w.$])|\bthis\.)(\w{1,60})(?:\s?:[^=\n;]{0,100})?\s?=\s{0,9}"
    r"(?:module\.exports\s?=\s?)?|\b(?:export\s{1,9}default|module\.exports\s?=)\s{1,9})" + _CREATOR
)
# function makeApp() { return new Hono() }
_MAKES = re.compile(r"(?:\breturn\s{1,9}|=>\s{0,9}\(?\s{0,9})" + _CREATOR)
_RETURNED = re.compile(r"\breturn\s{1,9}(\w{1,60})")
# app = createApp(), and const api = app
_ASSIGNED_CALL = re.compile(
    r"(?<![\w.$])(\w{1,60})\s?=\s?(?:await\s)?(\w{1,60})(?:<[^()\n]{0,100}>)?\("
)
_ALIAS = re.compile(r"(?<![\w.$])(\w{1,60})\s?=\s?(\w{1,60})[ \t]{0,9}(?=[;\n])")
# (instance, options) => and function (f) {: the first parameter of a function
_FIRST_PARAMETER = re.compile(
    r"(?:\bfunction\b\s?\w{0,60}\s?|(?:[=(]|\bdefault)\s?(?:async\s?)?)\(\s?(\w{1,60})\b"
    r"[^()]{0,100}\)\s?(?::[^=>{\n]{0,100})?(?:=>|\{)"
)
# routes.forEach(({ path, route }) => ..., and for (const r of routes)
_LOOP = re.compile(
    r"\b(\w{1,60})\.forEach\(\s?(?:async\s)?\(?\s?(\{[\w\s,]{1,80}\}|\w{1,60})"
    r"|\bfor\s?\(\s?(?:const|let|var)\s(\{[\w\s,]{1,80}\}|\w{1,60})\sof\s(\w{1,60})\s?\)"
)
_AWAITED = re.compile(r"\bawait\s{1,9}import\s?\(")
# registerRoutes(app: Express), and without types: (app) => or function (router)
_GIVEN = re.compile(
    r"\b(\w{1,60})\s?:\s?(?:\w{1,20}\.)?(?:Express|Application|I?Router|FastifyInstance|Hono)\b"
    r"|(?:\bfunction\s?\w{0,60}\s?|(?:[=(]|\bdefault)\s?(?:async\s?)?)\(\s?(app|router|fastify|server)\s?"
    r"(?:,[^()]{0,100})?\)\s?(?:=>|\{)"
    r"|\.register\(\s{0,99}(?:async\s?)?"  # register(function (child) {...}) or (child) => ...
    r"(?:function\b\s?\w{0,60}\s?\(\s?(\w{1,60})|\(?(\w{1,60})[^()]{0,60}\)?\s?=>)"
)
_REGISTERED = re.compile(r"\.register\(\s{0,99}(\w{1,60})\s{0,9}[,)]")
# require("./x") and import("./x"): the file that is handed over
_LOADED = re.compile(r"(?:require|(?:await\s)?import)\(\s?[\"']([^\"'\n]{1,200})[\"']\s?\)")
# TanStack Start, now and in older versions
_FILE_ROUTE = re.compile(r"\bcreate(?:Server)?FileRoute(\()")
_HANDLERS = re.compile(
    r"(?:\bhandlers\s?:\s?(?:\([^()]{0,60}\)\s?=>\s?createHandlers\(\s?)?|\.methods\(\s?)(?=\{)"
)
_MIDDLEWARE = re.compile(r"\bmiddleware\s?:\s?(?=\[)|\.middleware\(\s?(?=\[)")
_METHOD = re.compile(r"GET|POST|PUT|PATCH|DELETE|ANY")

_VERBS = r"(get|post|put|patch|delete|all|use|route|register|addHook|basePath)"
# The type between "<" and ">" can have brackets and "=>" in it. A comment is blank here.
_TYPED = r"\s{0,99}(?:<[^\n]{0,300}?>(?<!=>)\s?)?\("
_CALL = re.compile(rf"(?<![\w.$])(?:this\.)?(\w{{1,60}})\s{{0,99}}\??\.\s?{_VERBS}{_TYPED}")
_CHAINED = re.compile(rf"\s{{0,99}}\??\.\s?{_VERBS}{_TYPED}")
# The net, for what BREAK doesn't read: a call that looks like it registers a route, whatever it
# is called on. `x.delete("/x", handler)`, x.on(...), x.openapi(...), x.route(...).
_ROUTE_LIKE = re.compile(
    r"\.\s{0,99}(get|post|put|patch|delete|all|use|on|openapi|route|register)\s{0,99}"
    r"(?:<[^\n]{0,300}?>(?<!=>)\s{0,9})?(\()"
)
_RECEIVER = re.compile(r"([A-Za-z_$][\w$]{0,60})\s{0,9}\??\s{0,9}\Z")
# These have get() and delete() too, and take a function as a value or a callback.
# $ and jQuery: get() and post() there ask the server, they don't answer.
_NOT_A_SERVER = re.compile(
    r"(?i)cache|store|map|client|axios|fetch|mock|^page$|^agent$|^\$$|^jquery$"
)
# Folders whose files a browser loads, unless they import a server
_BROWSER_FOLDERS = frozenset({"public", "static", "client"})
# But routes/public/orders.js is code of the server, and so is a file that Node.js loads.
_SERVER_FOLDERS = frozenset(
    {"server", "backend", "api", "routes", "routers", "controllers", "plugins", "handlers"}
)
_NODE_MODULE = re.compile(r"\bmodule\.exports\b|\brequire\(")
_SERVER_IMPORT = re.compile(r"[\"'](?:express|hono|fastify)[\"'/]")
_IS_FUNCTION = re.compile(
    r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b"
    r"|[^=\n]{0,200}=\s*(?:async\s*)?(?:function\b|(?:\([^()]{0,200}\)|\w+)\s*(?::[^=\n{]{0,100})?=>)"
    r"|\s*(?:(?:public|private|protected|static|async)\s+)*\w+\s*\([^()]{0,200}\)\s*(?::[^{;=]{0,100})?\{"
)
# What a function given to use() does, if it is a route written by hand
_WRAPPER = re.compile(r"(?i)async|catch")
_DISPATCH = re.compile(
    r"\.(?:method|path|url|originalUrl|pathname)\s?(?:[=!]==?|\.(?:startsWith|match|includes)\()"
    r"|\bswitch\s?\(\s?[\w.]{0,30}\.(?:method|path|url)\b"
)
_CHANGES = re.compile(
    r"\.(?:delete|destroy|remove|update|create|insert|upsert|save|drop|truncate)\w{0,20}\("
    r"|\b(?:DELETE\s{1,9}FROM|INSERT\s{1,9}INTO|UPDATE\s{1,9}\w{1,60}\s{1,9}SET|DROP\s{1,9}TABLE)\b"
)
_REPLIES = re.compile(r"\.(?:json|send|sendStatus|end|redirect|render|text|html)\(")
_SENDS_A_FILE = re.compile(r"\.(?:sendFile|sendfile|redirect)\(")
_GIVES_APP = re.compile(r"(?<![\w.$])(\w{1,60})\(([\w\s,]{1,200})\)")  # registerRoutes(app)
_PREFIX = re.compile(r"\bprefix\s?:\s?[\"'`]([^\"'`\n]{0,200})")
_REQUIRED = re.compile(r"require\(\s?[\"']([^\"'\n]{1,200})[\"']\s?\)")
_REQUIRED_NAME = re.compile(r"\s?\.(\w{1,60})")
# A name in an object, also async name() {}, *name() {}, "name": and ["name"]:
_KEY = re.compile(
    r"(?:async\s+(?=[\w*\[\"']))?(?:\*\s?)?\[?\s?[\"']?(\w{1,40})[\"']?(?:\s?\])?(\s?:\s?)?"
)
# app[method]("/x", handler): only running the code shows what this registers
_COMPUTED = re.compile(r"(?<![\w.$])(\w{1,60})\[[^\[\]\n]{1,60}\]\(")
_PLAIN_ADDRESS = re.compile(r"\[?\s?[\"'`]([/*][^\"'`\n]{0,300})[\"'`]")
_TERM = re.compile(
    r"(\"[^\"\n]{0,300}\"|'[^'\n]{0,300}'|`[^`\n]{0,300}`)|([A-Za-z_$][\w$.]{0,100})|(\S)"
)
_FILLED_IN = re.compile(r"\$\{\s?([\w$.]{1,100})\s?\}")
# const API = "/api", or { ADMIN: "/admin" }
_CONSTANT = re.compile(
    r"\b(\w{1,80})(?:\s?:\s?string)?\s?[=:]\s?[\"'`]([^\"'`$\n]{0,300})[\"'`](?!\s{0,3}\+)"
)
_SERVERS = ("express", "hono", "fastify")
_DOTTED = re.compile(r"[\s.]{0,200}+((?:[A-Za-z_$][\w$]{0,60}[?!]?\.){0,3}[A-Za-z_$][\w$]{0,60})")
_SPLITTER = re.compile(r"[,(\[{]")
_PARAMETER = re.compile(r"(\w{1,60})")
_HOOKS = ("onRequest", "preValidation", "preHandler")

# A function inside another one, a method of a class, or a function in an object
_INNER = re.compile(
    r"^[ \t]{1,80}(?:(?:public|private|protected|static|async|const|let|var|function)\s{1,9}){0,4}"
    r"(\w{1,80})\s?(?:(?::[^=\n(]{0,100})?=\s?|:\s?)?(?:async\s?)?(?:function\s?\w{0,60}\s?)?"
    r"(?:<[^()\n]{0,100}>)?\(",
    re.MULTILINE,
)
_BODY = re.compile(r"[^;{}\n]{0,200}\{")
_NOT_A_NAME = {"if", "for", "while", "switch", "catch", "return", "function", "await"}
_HELPER_CALL = re.compile(r"(?<![\w.$])((?:\w{1,60}\.){0,3}\w{1,60})\s?\(")

# Middleware that we can't read, judged by its name
_NO_GUARD = re.compile(r"(?i)limit|log|cors|pars|upload|static|valid|helmet|error")
_ADMIN_GUARD = re.compile(
    r"(?i)admin|role|permission|staff|superuser|basic_?auth|bearer_?auth|authorize|restrict"
)
_LOGIN_GUARD = re.compile(r"(?i)auth|log_?in|logged|signed|session|jwt|token|protect|user")

# These only tell the visitor whether they are an admin, or let them become one.
_ABOUT_ME = re.compile(r"(?i)admin/(?:check|me|session|status|verify|whoami)/?$")

MAX_ROUTES = 3_000  # these limits only matter in hostile files; reaching one gives a warning
MAX_CALLS = 200  # middleware of one router, chained calls, or helpers called by one handler
MAX_MOUNTS = 20  # places where one router is mounted
MAX_PARTS = 50  # values between one pair of brackets
MAX_GUARDS = 200  # for one route. With this many, we may not have seen all of them.

Span = tuple[int, int]
Place = tuple[str, int, int]  # (file, start, end)
Router = tuple[str, str]  # (file, the router's name there)


class Route(NamedTuple):
    path: str  # the file with the registration
    start: int
    method: str  # GET, POST... or ALL
    url: str
    guards: tuple[Place, ...]  # everything that runs before the handler
    handlers: tuple[tuple[str, Piece], ...]  # empty if we can't find it
    in_start: bool = False  # TanStack Start
    handler: Span = (0, 0)  # the code that names the handler
    address_known: bool = True
    for_staff: bool = False  # below /staff, in an app that knows this role
    # For each guard: the address that Express shows it in req.path. app.use("/api", guard) and a
    # mounted router cut off their own part. None if we can't tell.
    seen: tuple[str | None, ...] = ()

    @property
    def is_admin(self) -> bool:
        return is_admin_path(self.url.strip("/") + "/") and not _ABOUT_ME.search(self.url)


class HelperCall(NamedTuple):
    """`storage.getNote(id)`: the call, and the function in this repo that it means."""

    start: int
    arguments: dict[str, Span]  # the helper's name for each value -> the value in the call
    path: str
    piece: Piece


def _is_inline(text: str) -> bool:
    """Is this a function written in place? Also `(request) {}`, from `handler(request) {}`."""
    return "=>" in text or bool(re.match(r"(?:async\s)?function\b|\(", text))


class _Use(NamedTuple):
    start: int
    url: str
    guards: list[Place]


class _Mount(NamedTuple):
    """`app.use("/admin", requireAdmin, router)`: one way into `router`."""

    parent: Router
    use: _Use
    scope: Span  # the routes of the child that this way leads to


def split(source: Source, opener: int) -> list[Span]:
    """Where each part between the brackets at `opener` is: `(a, b(c, d))` has two parts."""
    end, parts = source.pairs.get(opener, opener), []
    begin = position = opener + 1
    while position <= end and len(parts) < MAX_PARTS:
        found = _SPLITTER.search(source.bare, position, end)
        position = found.start() if found else end
        if found and found[0] != ",":
            position = max(source.pairs.get(position, position), position) + 1
            continue
        while begin < position and source.code[begin].isspace():
            begin += 1
        if begin < position:
            parts.append((begin, position))
        begin = position = position + 1
    return parts


def values_in(source: Source, opener: int) -> dict[str, Span]:
    """`{ preHandler: requireAdmin, handler }` -> where the value of each name is."""
    fields = {}
    for start, end in split(source, opener):
        key = _KEY.match(source.code, start, end)
        if not key:
            continue
        if key[2]:
            fields[key[1]] = key.end(), end
        elif source.code[key.end() : end].lstrip().startswith("("):  # handler(request) {}
            fields[key[1]] = source.code.index("(", key.end()), end
        else:
            fields[key[1]] = start, end
    return fields


@lru_cache(maxsize=500)
def _inner(source: Source) -> dict[str, list[Piece]]:
    """The functions that are not at the top level of a file, by name."""
    found: dict[str, list[Piece]] = {}
    for match in _INNER.finditer(source.bare):
        closer = source.pairs.get(match.end() - 1)
        body = _BODY.match(source.bare, closer + 1) if closer else None
        end = source.pairs.get(body.end() - 1) if body else None
        if end and match[1] not in _NOT_A_NAME:
            piece = Piece(match[1], match.start(), end + 1, False, False)
            found.setdefault(match[1], []).append(piece)
    return found


@lru_cache(maxsize=500)
def _constants(source: Source) -> dict[str, str]:
    """The texts that have a name in this file. Two texts with one name: we can't tell."""
    found: dict[str, str] = {}
    for name, text in _CONSTANT.findall(source.code):
        found[name] = text if found.get(name, text) == text else ""
    return found


def definitions(repo: Repo, path: str, name: str) -> list[tuple[str, Piece]]:
    """The functions that `requireAdmin` or `storage.getNote` can mean in this file."""
    source = parse(repo.files[path])
    owner, _, name = name.replace("?", "").replace("!", "").rpartition(".")
    if not owner:
        place = find_declaration(repo, path, name)
        if not place:
            return [(path, piece) for piece in _inner(source).get(name, [])[:5]]
        if place[1].default and not place[1].name:  # export default requireAdmin
            start, end = default_export(parse(repo.files[place[0]]))[0]
            return [(place[0], Piece(name, start, end, True, True))]
        return [place]
    owner = owner.rpartition(".")[2]
    origin = source.imports.get(owner)
    file = imported_file(repo, path, origin[1]) if origin else path
    if not file or not (origin or owner in source.by_name):
        return []
    if origin and origin[0] != "default":  # import { users } from "./controllers"
        file, original = exported_by(repo, file, origin[0])
        origin = original, origin[1]
    for _ in range(2):
        source = parse(repo.files[file])
        if name in source.by_name:
            return [(file, source.by_name[name])]
        if name in _inner(source):
            return [(file, piece) for piece in _inner(source)[name][:5]]
        made = source.by_name.get(origin[0] if origin else owner)  # storage = new PgStorage()
        made = re.search(r"\bnew (\w{1,80})", source.bare[made.start : made.end]) if made else None
        place = find_declaration(repo, file, made[1]) if made else None
        if not place:
            break
        file = place[0]
    return []


def helper_calls(repo: Repo, path: str, start: int, end: int) -> Iterator[HelperCall]:
    """The calls in this handler to functions of this repo."""
    source = parse(repo.files[path])
    for match in islice(_HELPER_CALL.finditer(source.bare, start, end), MAX_CALLS):
        for file, piece in definitions(repo, path, match[1]):
            helper = parse(repo.files[file])
            opener = helper.bare.find("(", piece.start, piece.end)
            words = (_PARAMETER.match(helper.bare, at) for at, _ in split(helper, opener))
            names = [word[1] if word else "" for word in words]
            values = split(source, match.end() - 1)
            yield HelperCall(match.start(), dict(zip(names, values, strict=False)), file, piece)


def _join(*parts: str) -> str:
    return "/" + "/".join(part.strip("/") for part in parts if part.strip("/"))


def _covers(prefix: str, url: str) -> bool:
    prefix = prefix.split("*")[0].rstrip("/")
    return url == prefix or url.startswith(prefix + "/")


def _rest(prefix: str, url: str) -> str | None:
    """What is left of the address in app.use(prefix, ...). None if we can't tell."""
    if re.search(r"[:*]", prefix):
        return None
    return _join(url.removeprefix(prefix.rstrip("/")))


class Routes:
    """All registered routes of a repo."""

    def __init__(self, access: Access) -> None:
        self.access, self.repo = access, access.repo
        self._routers: dict[str, dict[str, list[int]]] = {}  # file -> name -> where it is made
        self._uses: dict[Router, list[_Use]] = {}
        self._parents: dict[Router, list[_Mount]] = {}  # every place where a router is mounted
        self._unmounted: set[Router] = set()  # routers with more mounts than we follow
        self._tests = test_files(self.repo)
        self._bases: dict[Router, str] = {}  # new Hono().basePath("/api")
        self._lost: Counter[str] = Counter()  # file -> calls that we can't follow at all
        self._over: Counter[str] = Counter()  # file -> routes above MAX_ROUTES, left out
        self._alias: dict[Router, str] = {}  # const api = app: (file, "api") -> "app"
        self._plain: set[Router] = set()  # Router(): without a mount it has no address
        self._plugins: set[Router] = set()  # a Fastify plugin: the same
        self._made: set[Router] = set()  # an app or a router that is made in its file
        self._fastify_files: dict[str, bool] = {}  # for _is_fastify()
        self._homeless: set[tuple[str, int]] = set()  # (file, start) of routes on such a router
        self._lists: dict[tuple[str, str], list[int]] = {}  # (file, list) -> its entries
        self._answers_of: dict[tuple[str, str, bool], bool] = {}  # for _answers()
        self._seen: set[tuple[str, int]] = set()  # (file, "(") of each call that was read
        # (file, name) -> the functions given to register() whose parameter has that name
        self._blocks: dict[Router, list[tuple[int, int]]] = {}
        found: list[tuple[Router, int, str, str | None, list[Place], Span]] = []
        for path in self.repo.files:
            if path.endswith((".ts", ".js", ".mjs", ".cjs", ".mts", ".tsx", ".jsx")):
                self._find_routers(path)
        for _ in range(2):  # twice: a factory can use another factory
            for path in self.repo.files:
                if is_code(path):
                    self._find_more_routers(path)
        for path in list(self._routers):
            self._find_plugins(path)
        for path in self._routers:
            for registration in self._read(path):  # read all of it: it may mount routers
                if len(found) < MAX_ROUTES:
                    found.append(registration)
                else:
                    self._over[path] += 1
        self.all: list[Route] = []
        for registration in found:
            if len(self.all) < MAX_ROUTES:
                self._add(self._ways(*registration))
            else:
                self._over[registration[0][0]] += 1
        for path in self.repo.files:
            if path.endswith((".ts", ".tsx", ".js", ".jsx")):
                self._add(self._file_routes(path))
            if is_code(path):
                self._lost[path] += self._unread_routes(path)
        self._handlers: dict[str, dict[Span, list[Route]]] = {}  # file -> place -> its routes
        self._starts: dict[str, list[int]] = {}
        for route in self.all:
            self._starts.setdefault(route.path, []).append(route.start)
            for file, piece in route.handlers:
                handlers = self._handlers.setdefault(file, {})
                handlers.setdefault((piece.start, piece.end), []).append(route)

    def _add(self, routes: Iterable[Route]) -> None:
        for route in routes:
            if len(self.all) < MAX_ROUTES:
                self.all.append(route)
            else:
                self._over[route.path] += 1

    def pieces(self, path: str) -> Iterator[tuple[Piece, tuple[Route, ...]]]:
        """The top-level pieces of a file. One that registers routes is cut into its handlers."""
        handlers, whole = self._handlers.get(path, {}), set()
        pieces = parse(self.repo.files[path]).pieces
        places = {(piece.start, piece.end) for piece in pieces}
        cuts = self._starts.get(path, []) + [place[0] for place in handlers if place not in places]
        cuts = sorted(cuts)
        for piece in pieces:
            place = piece.start, piece.end
            if place in handlers or bisect_left(cuts, place[0]) == bisect_left(cuts, place[1]):
                whole.add(place)
                yield piece, tuple(handlers.get(place, ()))
        for place, routes in handlers.items():
            if place not in whole:
                yield Piece(routes[0].method, *place, True, False), tuple(routes)

    def not_followed(self) -> dict[str, int]:
        """File -> how many of its routes BREAK can't judge: "nothing found" must not hide them."""
        lost, tests = self._lost.copy(), self._tests
        for route in self.all:
            found = route.address_known and (route.handlers or self._from_package(route))
            placed = (route.path, route.start) not in self._homeless
            if found and placed and len(route.guards) < MAX_GUARDS:
                continue
            if self.guard_level(route) is not Level.ADMIN:
                lost[route.path] += 1
        installed = self._installed
        # A variable called `app` or `server` can also be something else.
        sure = {
            path: count
            for path, count in lost.items()
            if installed & set(_SERVERS) or re.search("|".join(_SERVERS), self.repo.files[path])
        }
        total = Counter(sure) + self._over  # too many routes: say so in any case
        return {path: count for path, count in sorted(total.items()) if path not in tests}

    @cached_property
    def _installed(self) -> frozenset[str]:
        return frozenset(name for text in self._manifests() for name in packages_in(text))

    def _manifests(self) -> list[str]:
        return [t for p, t in self.repo.files.items() if p.rpartition("/")[2] == "package.json"]

    def _is_package(self, path: str, name: str) -> bool | None:
        """Does this name come from a package (True), from a file of this app (False)?"""
        origin = parse(self.repo.files[path]).imports.get(name.partition(".")[0])
        if not origin:
            return None  # it is not imported
        if origin[1].startswith((".", "@/", "~/", "#", "src/")):
            return False
        if imported_file(self.repo, path, origin[1]):
            return False
        # @clerk/express is a package, but @controllers/admin can be a folder.
        package = "/".join(origin[1].split("/")[: 2 if origin[1].startswith("@") else 1])
        manifests = self._manifests()
        return not (
            manifests
            and package.startswith("@")
            and not any(package in packages_in(text) for text in manifests)
        )

    def _from_package(self, route: Route) -> bool:
        """Is the handler made by a package, such as `serve({ client })`? Then it is not a mistake
        in this app, unless it opens an admin page without a check."""
        source = parse(self.repo.files[route.path])
        names = [m[1] for m in islice(_DOTTED.finditer(source.bare, *route.handler), 5)]
        known = [self._is_package(route.path, name) for name in names]
        return True in known and False not in known and not route.is_admin

    def guard_level(self, route: Route) -> Level:
        """The strictest check that runs before the handler."""
        return max((self._guard(*guard) for guard in route.guards), default=Level.NONE)

    def _guard(self, path: str, start: int, end: int) -> Level:
        source = parse(self.repo.files[path])
        text = source.bare[start:end]
        if _is_inline(text) or text.startswith("async"):
            return self.access.level(path, start, end, 1)
        name = _DOTTED.match(source.bare, start, end)
        if not name:
            return Level.NONE
        places = definitions(self.repo, path, name[1])
        levels = [self.access.level(file, p.start, p.end, 1) for file, p in places]
        level = max(levels, default=Level.NONE)
        if level or places or _NO_GUARD.search(name[1]):
            return level
        if _ADMIN_GUARD.search(name[1]):
            return Level.ADMIN
        if _LOGIN_GUARD.search(name[1]):
            says_admin = re.search(r"(?i)[\"'`]admin", source.code[start:end])
            return Level.ADMIN if says_admin else Level.SIGNED_IN
        return Level.NONE

    # --- Reading the files ---

    def _find_routers(self, path: str) -> None:
        source = parse(self.repo.files[path])
        names: dict[str, list[int]] = {}
        for pattern in (_CREATED, _GIVEN):
            for match in pattern.finditer(source.bare):
                if pattern is _GIVEN and match.lastindex and match.lastindex >= 3:
                    opener = match.start() + len(".register")
                    end = source.pairs.get(opener, opener)
                    self._add_block(path, names, match[match.lastindex], match.start(), end)
                name = next(filter(None, match.groups()), "default")
                names.setdefault(name, []).append(match.start())
                if pattern is _CREATED:
                    self._made.add((path, name))
                    if match[0].endswith("Router("):
                        self._plain.add((path, name))
                elif self._is_fastify(path):
                    self._plugins.add((path, name))
        if names:
            self._routers[path] = names

    def _is_fastify(self, path: str) -> bool:
        """A file whose app-like parameters can only be Fastify's."""
        if path not in self._fastify_files:  # asked once for each parameter of a file
            text = self.repo.files[path]
            other = "express" in text or "hono" in text.lower()
            fastify = "fastify" in text or "fastify" in self._installed
            self._fastify_files[path] = fastify and not other
        return self._fastify_files[path]

    def _add_block(
        self, path: str, names: dict[str, list[int]], name: str, start: int, end: int
    ) -> None:
        """A function given to register() has routes of its own, also when its parameter has
        the same name as the app around it. Inside it the router is called name@start."""
        self._blocks.setdefault((path, name), []).append((start, end))
        names[f"{name}@{start}"] = [start]

    def _key(self, path: str, name: str, at: int) -> str:
        """The router that `name` means at this place."""
        blocks = self._blocks.get((path, name), [])
        last = bisect_left(blocks, (at + 1,))
        for start, end in reversed(blocks[max(last - 50, 0) : last]):  # the innermost first
            if start <= at < end:
                return f"{name}@{start}"
        return name

    def _find_plugins(self, path: str) -> None:
        """register(routes), where routes(app) is in the same file as `const app = Fastify()`."""
        source, names = parse(self.repo.files[path]), self._routers[path]
        for match in islice(_REGISTERED.finditer(source.bare), MAX_ROUTES):
            for file, piece in definitions(self.repo, path, match[1])[:1]:
                header = _FIRST_PARAMETER.search(source.bare, piece.start, piece.start + 300)
                if file != path or not header or len(names.get(header[1], [])) < 2:
                    continue
                if (piece.start, piece.end) not in self._blocks.get((path, header[1]), []):
                    self._add_block(path, names, header[1], piece.start, piece.end)
                    self._blocks[path, header[1]].sort()

    def _find_more_routers(self, path: str) -> None:
        """An app from a factory, another name for a router, and a Fastify plugin."""
        source = parse(self.repo.files[path])
        names = self._routers.get(path, {})
        used = self._route_receivers(path)
        for match in islice(_ALIAS.finditer(source.bare), MAX_ROUTES):
            alias, original = match[1], match[2]
            if alias in used and alias not in names and original in names:
                self._alias[path, alias] = self._alias.get((path, original), original)
                names = self._routers.setdefault(path, names)
                names[alias] = [match.start()]
        tried: set[tuple[str, str]] = set()
        for match in islice(_ASSIGNED_CALL.finditer(source.bare), MAX_ROUTES):
            name, factory = match[1], match[2]
            if name not in used or name in names or (name, factory) in tried:
                continue
            tried.add((name, factory))
            for file, piece in definitions(self.repo, path, factory)[:1]:
                made = self._made_by(file, piece)
                if made is None:
                    continue
                names = self._routers.setdefault(path, names)
                names[name] = [match.start()]
                if made:  # what the factory says in use() counts for this app too
                    end = len(self.repo.files[file])
                    self._mount((path, name), (file, made), _Use(end, "", []), (0, end))
        if not ("fastify" in self.repo.files[path] or "fastify" in self._installed):
            return
        for match in islice(_FIRST_PARAMETER.finditer(source.bare), MAX_ROUTES):
            if match[1] in used and match[1] not in names:
                names = self._routers.setdefault(path, names)
                names[match[1]] = [match.start()]
                if self._is_fastify(path):
                    self._plugins.add((path, match[1]))

    def _route_receivers(self, path: str) -> set[str]:
        """The names on which something is called that looks like a route."""
        source, found = parse(self.repo.files[path]), set()
        if self._is_for_browser(path):
            return found
        for match in islice(_ROUTE_LIKE.finditer(source.bare), MAX_ROUTES):
            receiver = _RECEIVER.search(source.bare, max(match.start() - 80, 0), match.start())
            name = receiver[1] if receiver else ""
            if not name or name in found or _NOT_A_SERVER.search(name):
                continue
            register = source.bare.startswith(".register", match.start())
            if register or self._looks_like_route(path, match[1], match.start(2)):
                found.add(name)
        return found

    def _made_by(self, file: str, piece: Piece) -> str | None:
        """Does this function give an app or a router? "" if it has no name, else the name."""
        source = parse(self.repo.files[file])
        for match in islice(_RETURNED.finditer(source.bare, piece.start, piece.end), 20):
            if match[1] in self._routers.get(file, {}):
                return match[1]
        return "" if _MAKES.search(source.bare, piece.start, piece.end) else None

    def _file_routes(self, path: str) -> Iterator[Route]:
        """createFileRoute("/api/x")({ server: { middleware: [auth], handlers: { POST } } })"""
        if "FileRoute(" not in self.repo.files[path]:
            return
        source = parse(self.repo.files[path])
        for match in islice(_FILE_ROUTE.finditer(source.bare), 5):
            address = split(source, match.start(1))
            url = self._address(path, address[0]) if address else ""
            for handlers in islice(_HANDLERS.finditer(source.bare, match.end()), 5):
                before = _MIDDLEWARE.search(source.bare, match.end(), handlers.start())
                guards = self._guards(path, [(before.end(), before.end() + 1)]) if before else []
                for method, handler in values_in(source, handlers.end()).items():
                    if not _METHOD.fullmatch(method):
                        continue
                    own = []
                    if source.bare[handler[0]] == "{":  # POST: { middleware, handler }
                        fields = values_in(source, handler[0])
                        own = self._guards(
                            path, [fields["middleware"]] if "middleware" in fields else []
                        )
                        handler = fields.get("handler", handler)
                    method = method.replace("ANY", "ALL")
                    registration = (path, ""), handler[0], method, url, guards + own, handler
                    for route in self._ways(*registration):
                        yield route._replace(in_start=True)

    def _calls(self, path: str) -> Iterator[tuple[Router, int, str, int, str]]:
        """(router, start, verb, "(", path so far) for each call on a router, also chained."""
        source, names = parse(self.repo.files[path]), self._routers[path]
        starts = [(m[1], m.start(), m[2], m.end() - 1) for m in _CALL.finditer(source.bare)]
        for match in _CREATED.finditer(source.bare):  # new Hono().get(...).post(...)
            starts.append((match[1] or "default", match.start(), "", match.end() - 1))
        for name, start, verb, opener in sorted(starts, key=lambda call: call[1]):
            base = ""
            for _ in range(MAX_CALLS if name in names else 0):
                if verb:
                    router = path, self._key(path, self._alias.get((path, name), name), start)
                    yield router, start, verb, opener, base
                if verb == "route" and len(split(source, opener)) == 1:
                    base = (
                        self._address(path, split(source, opener)[0]) or ""
                    )  # app.route("/x").get(...)
                chained = _CHAINED.match(source.bare, source.pairs.get(opener, opener) + 1)
                if not chained:
                    break
                start, verb, opener = chained.end() - 1, chained[1], chained.end() - 1
            else:
                if name in names:  # more calls in one chain than we follow
                    self._lost[path] += 1

    def _unread_routes(self, path: str) -> int:
        """How many calls in this file look like routes, but were not read as routes."""
        source = parse(self.repo.files[path])
        if self._is_for_browser(path):
            return 0
        count = 0
        for match in _ROUTE_LIKE.finditer(source.bare):
            if (path, match.start(2)) in self._seen:
                continue
            receiver = _RECEIVER.search(source.bare, max(match.start() - 80, 0), match.start())
            name = receiver[1] if receiver else ""  # "" after ")": new Hono().delete(...)
            if name and (_NOT_A_SERVER.search(name) or self._is_package(path, name)):
                continue  # axios.get("/x"), and msw's http.get("/x", answer) in a mock
            count += self._looks_like_route(path, match[1], match.start(2))
            if count == MAX_CALLS:
                break
        return count

    def _is_for_browser(self, path: str) -> bool:
        """Code that a browser loads: what looks like a route there asks a server."""
        source = parse(self.repo.files[path])
        if source.is_client:
            return True
        browser = app_of(self.repo, path)[1] is Kind.BROWSER
        folders = path.lower().split("/")[:-1]
        at = next((i for i, name in enumerate(folders) if name in _BROWSER_FOLDERS), None)
        # client/src/api/users.js is for the browser, server/routes/public/users.js is not.
        if at is not None and not _SERVER_FOLDERS & set(folders[:at]):
            browser = browser or not _NODE_MODULE.search(source.bare)
        return bool(browser) and not _SERVER_IMPORT.search(source.code)

    def _looks_like_route(self, path: str, verb: str, opener: int) -> bool:
        """An address and a function, in the forms that Express, Hono and Fastify use."""
        source = parse(self.repo.files[path])
        parts = split(source, opener)
        if not parts:
            return False
        if verb == "openapi":
            return any(self._is_function(path, part) for part in parts[1:])
        if verb == "route" and source.bare[parts[0][0]] == "{":  # route({ url, handler })
            return "handler" in values_in(source, parts[0][0])
        if verb == "on":  # on("DELETE", "/x", handler), but socket.on("message", handler)
            if len(parts) < 2 or not _METHOD.search(source.code[slice(*parts[0])]):
                return False
            parts = parts[1:]
        address = self._address(path, parts[0])
        if verb == "use":
            url = address if address and address.startswith(("/", "*")) else ""
            return self._answers(path, parts[-1], bool(url.strip("/*")))
        if not address or not address.startswith(("/", "*")):
            return False
        if verb == "route" and len(parts) == 1:  # route("/x").delete(handler)
            chained = _CHAINED.match(source.bare, source.pairs.get(opener, opener) + 1)
            parts = split(source, chained.end() - 1) if chained else []
            return any(self._is_function(path, part) for part in parts)
        return any(self._is_function(path, part) for part in parts[1:])

    def _answers(self, path: str, part: Span, addressed: bool) -> bool:
        """Does this, given to use(), answer requests by itself? Then it is a route."""
        source = parse(self.repo.files[path])
        if _is_inline(source.bare[slice(*part)]):
            return self._answering(path, part, addressed)
        key = path, source.code[slice(*part)], addressed
        if key not in self._answers_of:  # one function can be given to many use() calls
            places = self._functions(path, part)
            self._answers_of[key] = any(self._answering(f, p, addressed) for f, p in places)
        return self._answers_of[key]

    def _functions(self, path: str, part: Span, depth: int = 0) -> list[tuple[str, Span]]:
        """The functions of this app that `wipe`, `asyncHandler(wipe)` or require("./wipe") name."""
        source = parse(self.repo.files[path])
        required = _REQUIRED.match(source.code, *part)
        if required:
            file = imported_file(self.repo, path, required[1])
            return [(file, p) for p in default_export(parse(self.repo.files[file]))] if file else []
        name = _DOTTED.match(source.bare, *part)
        if not name:
            return []
        if source.bare[name.end() : name.end() + 1] == "(":
            # express.static("x") and cors() make middleware; a wrapper only passes one on.
            inside = split(source, name.end()) if _WRAPPER.search(name[1]) and depth < 2 else []
            return self._functions(path, inside[0], depth + 1) if inside else []
        return [
            (file, (piece.start, piece.end))
            for file, piece in definitions(self.repo, path, name[1])
            if _IS_FUNCTION.match(parse(self.repo.files[file]).bare, piece.start, piece.end)
        ]

    def _answering(self, path: str, place: Span, addressed: bool) -> bool:
        source = parse(self.repo.files[path])
        bare, code = source.bare[slice(*place)], source.code[slice(*place)]
        opener = source.bare.find("(", *place)
        if opener >= 0 and len(split(source, opener)) == 4:
            return False  # (err, req, res, next) only runs after an error
        if "404" in code:  # a handler for unknown addresses opens nothing
            return False
        changes = bool(_CHANGES.search(code))
        if "next" not in bare:  # it never passes the request on
            if addressed:
                return changes or not _SENDS_A_FILE.search(bare)
            return changes and bool(_DISPATCH.search(bare))
        # It passes some requests on: a route if it picks them by hand and changes data.
        return changes and bool(_DISPATCH.search(bare) and _REPLIES.search(bare))

    def _is_function(self, path: str, part: Span, depth: int = 0) -> bool:
        source = parse(self.repo.files[path])
        text = source.bare[slice(*part)]
        if text.startswith("{"):
            return "handler" in values_in(source, part[0])
        if text.startswith("["):
            inside = split(source, part[0]) if depth < 2 else []
            return any(self._is_function(path, p, depth + 1) for p in inside)
        if _is_inline(text):
            return True
        name = _DOTTED.match(source.bare, *part)
        if not name:
            return False
        if source.bare[name.end() : name.end() + 1] == "(":  # asyncHandler(wipe)
            inside = split(source, name.end()) if depth < 2 else []
            return any(self._is_function(path, p, depth + 1) for p in inside)
        name = name[1].removeprefix("this.")
        places = definitions(self.repo, path, name)
        if places:
            return any(
                _IS_FUNCTION.match(parse(self.repo.files[file]).bare, piece.start, piece.end)
                for file, piece in places
            )
        origin = source.imports.get(name.partition(".")[0])
        local = origin and origin[1].startswith((".", "@/", "~/"))
        return bool(local) and not imported_file(self.repo, path, origin[1])

    def _address(self, path: str, part: Span) -> str | None:
        """The address in "/x", ["/a", "/b"], `${API}/x`, API + "/x" or /^.x/.

        "" if it is a text but no address. None if BREAK can't tell what it is.
        """
        source = parse(self.repo.files[path])
        text = source.code[part[0] : min(part[1], part[0] + 600)]
        plain = _PLAIN_ADDRESS.match(text)
        if plain and "+" not in text[plain.end() :]:
            return plain[1]
        if text.startswith("/"):  # a regular expression
            return "/" + text.replace("\\", "").strip("/^$")
        address = ""
        for quoted, name, other in _TERM.findall(text):
            if other and other != "+":
                return None
            address += self._constant(path, name) if name else ""
            address += _FILLED_IN.sub(lambda m: self._constant(path, m[1]), quoted[1:-1])
        if address.startswith(("/", "*")) and address.strip("/"):
            return address
        return "" if text[0] in "\"'" and "+" not in text else None

    def _constant(self, path: str, name: str) -> str:
        """The text that `API` or `PATHS.admin` stands for, or "" if we can't find it."""
        first, _, rest = name.partition(".")
        origin = parse(self.repo.files[path]).imports.get(first)
        file = imported_file(self.repo, path, origin[1]) if origin else path
        if origin and not rest and origin[0] != "default":
            name = origin[0]
        texts = _constants(parse(self.repo.files[file])) if file else {}
        return texts.get(name.rpartition(".")[2], "")

    def _read(self, path: str) -> Iterator[tuple[Router, int, str, str | None, list[Place], Span]]:
        source = parse(self.repo.files[path])
        for match in _GIVES_APP.finditer(source.bare):
            for name in re.findall(r"\w+", match[2]):
                if name in self._routers[path]:
                    child, scope = self._router(path, (match.start(1), match.end(1)))
                    real = self._alias.get((path, name), name)
                    parent = path, self._key(path, real, match.start())
                    self._mount(child, parent, _Use(match.start(), "", []), scope)
        computed = _COMPUTED.finditer(source.bare)
        self._lost[path] += sum(match[1] in self._routers[path] for match in computed)
        routed = -1  # the "(" of the last route("/x"), which gets its calls behind it
        for router, start, verb, opener, base in self._calls(path):
            parts = split(source, opener)
            if not parts:
                continue
            if len(parts) == MAX_PARTS:  # there may be more, and the handler comes last
                self._lost[path] += 1
            # Before the address: `route.path` would be read as the first path of the list.
            if verb == "use" and len(parts) == 2 and self._add_looped(router, start, parts):
                self._seen.add((path, opener))
                continue
            address = self._address(path, parts[0])
            is_text = source.code[parts[0][0]] in "\"'`[" or bool(address)
            url = address or ""
            fastify = verb == "route" and source.bare[parts[0][0]] == "{"  # route({...})
            # route(options): the address and the handler are somewhere else.
            unknown = verb == "route" and len(parts) == 1 and address is None and not fastify
            if unknown and not _CHAINED.match(source.bare, source.pairs.get(opener, opener) + 1):
                self._lost[path] += 1
                self._seen.add((path, opener))
            if verb == "route" and len(parts) == 1:
                routed = opener
            if verb == "basePath":
                self._bases[router] = url
            elif verb in ("use", "register", "addHook") or (verb == "route" and len(parts) > 1):
                if self._add_use(router, start, verb, url, parts[1:] if is_text else parts):
                    self._seen.add((path, opener))
            elif fastify:
                self._seen.add((path, opener))
                fields = values_in(source, parts[0][0])
                if "handler" in fields and "url" in fields:
                    method = re.search(
                        r"[A-Z]{3,6}", source.code[slice(*fields.get("method", (0, 0)))]
                    )
                    guards = self._guards(path, parts)
                    url = self._address(path, fields["url"])
                    yield (
                        router,
                        start,
                        method[0] if method else "ALL",
                        url,
                        guards,
                        fields["handler"],
                    )
                else:
                    self._lost[path] += 1
            elif verb != "route" and (address != "" and len(parts) > 1 or base):
                parts = parts[1:] if is_text or not base else parts
                if not parts:  # route("/x").delete("/y"): no function at all
                    continue
                handler = parts[-1]
                if source.bare[handler[0]] == "{":  # get("/x", { preHandler, handler })
                    handler = values_in(source, handler[0]).get("handler", handler)
                    guards = self._guards(path, parts)
                else:
                    guards = self._guards(path, parts[:-1])
                self._seen.add((path, opener))
                if base:  # so the route("/x") before it was followed too
                    self._seen.add((path, routed))
                yield router, start, verb.upper(), base or address, guards, handler

    def _add_use(self, router: Router, start: int, verb: str, url: str, parts: list[Span]) -> bool:
        """True if a router was mounted or the call was counted as not followed."""
        path = router[0]
        source = parse(self.repo.files[path])
        if verb == "register":  # Fastify: register(adminRoutes, { prefix: "/admin" })
            # Only in the options: with one part, that is the plugin itself.
            prefix = _PREFIX.search(source.code, *parts[-1]) if len(parts) > 1 else None
            url, parts = prefix[1] if prefix else "", parts[:1]
        read = False
        guards = []
        for part in parts:
            if verb == "use" and _AWAITED.search(source.bare, *part):
                self._lost[path] += 1
                read = True
            child, scope = self._router(path, part)
            if child:
                read = True
                self._mount(child, router, _Use(start, url, list(guards)), scope)
            elif part == parts[-1] and url and self._is_missing(path, part):
                self._lost[path] += 1
                read = True
            elif verb in ("use", "addHook"):
                guards += self._guards(path, [part])[: MAX_GUARDS - len(guards)]
        uses = self._uses.setdefault(router, [])
        if guards and len(uses) < MAX_CALLS:
            uses.append(_Use(start, _join(url), guards))
        return read

    def _add_looped(self, router: Router, start: int, parts: list[Span]) -> bool:
        """`list.forEach((r) => router.use(r.path, r.route))`: mount each entry of the list.
        True if this is such a loop. A list that we can't read counts as not followed."""
        path = router[0]
        source = parse(self.repo.files[path])
        names = [_DOTTED.match(source.bare, *part) for part in parts]
        if not all(names):
            return False
        address, child = (name[1] for name in names)
        loops = list(_LOOP.finditer(source.bare, max(start - 300, 0), start))
        if not loops:
            return False
        loop = loops[-1]  # the nearest one
        variable = loop[2] or loop[3]
        if variable.startswith("{"):
            expected = re.findall(r"\w+", variable)
            fields = address, child
        else:
            expected = [variable]
            if not (address.startswith(f"{variable}.") and child.startswith(f"{variable}.")):
                return False
            fields = address.partition(".")[2], child.partition(".")[2]
        if not {address.partition(".")[0], child.partition(".")[0]} <= set(expected):
            return False
        listed = path, loop[1] or loop[4]
        if listed not in self._lists:  # search the file once, however many loops use the list
            self._lists[listed] = self._list_of(source, listed[1])
        entries = self._lists[listed]
        for entry in entries:
            values = values_in(source, entry)
            url = None
            if fields[0] in values and fields[1] in values:
                url = self._address(path, values[fields[0]])
                found, scope = self._router(path, values[fields[1]])
            if url is None or not found:
                self._lost[path] += 1
            else:
                self._mount(found, router, _Use(start, url, []), scope)
        if not entries:
            self._lost[path] += 1
        return True

    def _list_of(self, source: Source, name: str) -> list[int]:
        """Where each object starts in `const name = [{...}, {...}]`."""
        made = re.search(rf"\b(?:const|let|var)\s{name}\s?(?::[^=;]{{0,100}})?=\s?\[", source.bare)
        if not made:
            return []
        entries = split(source, made.end() - 1)
        return [at for at, _ in entries[:MAX_MOUNTS] if source.bare[at] == "{"]

    def _is_missing(self, path: str, part: Span) -> bool:
        """Is this a router of this app that we can't find? Then its routes have a wrong address."""
        name = _DOTTED.match(parse(self.repo.files[path]).bare, *part)
        if not name or self._is_package(path, name[1]) is not False:
            return False
        return not definitions(self.repo, path, name[1])

    def _guards(self, path: str, parts: list[Span]) -> list[Place]:
        """The middleware in `a, [b, c], { preHandler: d }`, one by one."""
        source, found = parse(self.repo.files[path]), []
        for start, end in parts:
            if source.bare[start] == "[":
                found += self._guards(path, split(source, start))
            elif source.bare[start] == "{":
                fields = values_in(source, start)
                found += self._guards(path, [fields[hook] for hook in _HOOKS if hook in fields])
            else:
                found.append((path, start, end))
            if len(found) >= MAX_GUARDS:
                break
        return found[:MAX_GUARDS]

    def _mount(self, child: Router, parent: Router, use: _Use, scope: Span) -> None:
        # A test that mounts a router of the app is not a way into the app.
        if child == parent or parent[0] in self._tests and child[0] not in self._tests:
            return
        mounts = self._parents.setdefault(child, [])
        if len(mounts) < MAX_MOUNTS:
            mounts.append(_Mount(parent, use, scope))
        else:
            self._unmounted.add(child)

    def _scope(self, router: Router, place: Span) -> Span:
        """Which routes of `router` a mount leads to. Two functions of one file can both call
        their parameter `router`: then only those in the function that was mounted."""
        positions = self._routers[router[0]][router[1]]
        return place if len(positions) > 1 else (0, len(self.repo.files[router[0]]))

    def _router(self, path: str, part: Span) -> tuple[Router | None, Span]:
        """The router that `adminRouter`, `require("./admin")` or `makeRoutes()` means, and
        where its routes are."""
        source = parse(self.repo.files[path])
        # register((admin) => {...}). Another register( can stand right before this one.
        near = _GIVEN.finditer(source.bare, max(part[0] - 60, 0), min(part[0] + 200, part[1]))
        for inline in near:
            group = inline.lastindex or 0
            if group >= 3 and inline.start() < part[0] <= inline.start(group):
                name = self._key(path, inline[group], inline.start(group))
                return (path, name), self._scope((path, name), part)
        required = _LOADED.match(source.code, *part)
        name = _DOTTED.match(source.bare, *part)
        if required:
            file = imported_file(self.repo, path, required[1])
            places = default_export(parse(self.repo.files[file])) if file else []
        elif name and name[1] in self._routers[path] and name[1] not in source.imports:
            real = self._key(path, self._alias.get((path, name[1]), name[1]), part[0])
            return (path, real), (0, len(source.code))
        else:
            found = definitions(self.repo, path, name[1]) if name else []
            file = found[0][0] if found else None
            places = [(piece.start, piece.end) for _, piece in found]
        for name, positions in self._routers.get(file, {}).items():
            for start, end in places:
                inside = [at for at in positions if start <= at < end]
                if inside:
                    real = self._key(file, name, inside[0])
                    return (file, real), self._scope((file, real), (start, end))
        return None, (0, 0)

    def _ways(
        self,
        router: Router,
        start: int,
        method: str,
        url: str | None,
        guards: list[Place],
        handler: Span,
    ) -> Iterator[Route]:
        """One registered handler: a Route for each way to it, because a router that is mounted
        twice can be protected in one place and open in the other."""
        path = router[0]
        address_known, url = url is not None, url or ""
        source = parse(self.repo.files[path])
        text = source.bare[slice(*handler)]
        handlers = [(path, Piece(method, *handler, True, False))]
        if not _is_inline(text):
            names = [m[1] for m in islice(_DOTTED.finditer(source.bare, *handler), 5)]
            names += [name.removesuffix(".bind") for name in names if name.endswith(".bind")]
            handlers = [place for name in names for place in definitions(self.repo, path, name)]
            handlers = handlers or self._required(path, handler)
        found: set[tuple[str, tuple[Place, ...], bool]] = set()
        followed, left_out = 0, False  # left_out: there are ways that we don't follow
        # (router, position in its file, address so far, checks so far, routers passed)
        todo = [(router, start, url, [(guard, "") for guard in guards], (router,))]
        while todo:
            place, at, url, guards, passed = todo.pop()
            url = _join(url)
            # Each check comes with the address that it sees. "" for the checks of the route itself
            guards = [(guard, url if seen == "" else seen) for guard, seen in guards]
            uses = [u for u in self._uses.get(place, []) if u.start < at and _covers(u.url, url)]
            earlier = ((guard, _rest(u.url, url)) for u in uses for guard in u.guards)
            guards = list(islice(chain(earlier, guards), MAX_GUARDS))
            url = _join(self._bases.get(place, ""), url)
            mounts = [
                mount
                for mount in self._parents.get(place, [])
                if mount.parent not in passed and mount.scope[0] <= at < mount.scope[1]
            ]
            left_out = left_out or place in self._unmounted
            if mounts and len(passed) <= 6:  # a router in a router in a router
                todo += [
                    (
                        parent,
                        use.start,
                        _join(use.url, url),
                        ([(guard, url) for guard in use.guards] + guards)[:MAX_GUARDS],
                        (*passed, parent),
                    )
                    for parent, use, _ in reversed(mounts)
                ]
                continue
            if followed == MAX_MOUNTS:  # routers mounted in routers: the ways multiply
                left_out = True
                break
            followed += 1
            # "@" is in the name of a function given to register(): see _add_block()
            loose = place in self._plain or place in self._plugins - self._made or "@" in place[1]
            if loose and place not in self._parents:
                self._homeless.add((path, start))  # still listed, at its own address
            checks = tuple(guard for guard, _ in guards)
            way = url, checks, address_known and not mounts  # deeper: address unknown
            if way in found:  # the same function mounted the router twice
                continue
            found.add(way)
            yield Route(
                path,
                start,
                method,
                url,
                way[1],
                tuple(handlers[:5]),
                handler=handler,
                address_known=way[2],
                for_staff=is_staff_area(self.repo, url),
                seen=tuple(seen for _, seen in guards),
            )
        self._lost[path] += left_out

    def _required(self, path: str, handler: Span) -> list[tuple[str, Piece]]:
        """The function in `require("./users")` or `require("./users").list`."""
        source = parse(self.repo.files[path])
        required = _REQUIRED.match(source.code, *handler)
        file = imported_file(self.repo, path, required[1]) if required else None
        if not file:
            return []
        name = _REQUIRED_NAME.match(source.code, required.end(), handler[1])
        if name:
            return definitions(self.repo, file, name[1])
        return [
            (file, Piece("", *place, True, True))
            for place in default_export(parse(self.repo.files[file]))[:1]
        ]


_last: list[Routes] = []


def routes_of(repo: Repo) -> Routes:
    """The routes of this repo. Several checks need them, so they are found only once."""
    if not _last or _last[0].repo is not repo:
        _last[:] = [Routes(Access(repo))]
    return _last[0]
