"""Doors of Flask and FastAPI: the functions under @app.route("/x") and @router.get("/x")."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import islice

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Door, Opens, Reason, Why
from breaksec.doors._python_app import Assignment, PythonApp, targets
from breaksec.doors._python_checks import Checks, make_door, plain_name, share_personal
from breaksec.doors._python_gate import OPEN, Gate, both, for_accounts, unsure, with_way_in
from breaksec.doors._python_logins import Logins
from breaksec.doors._python_reader import OWN, Env, Reader, Story, TooMuchCode, doubts_login
from breaksec.doors._python_ties import NOTHING, Sources
from breaksec.safety import is_test_code

_APPS = {"Flask", "FastAPI", "Quart", "Starlette"}
_PARTS = {"APIRouter", "Blueprint", "Api", "Namespace"}
_MOUNTS = {"include_router", "register_blueprint", "mount", "add_namespace"}
_OTHER_ROUTES = {"add_url_rule", "add_resource", "add_api_route", "add_route"}
_OTHER_ROUTES |= {"add_api_websocket_route", "add_websocket_route"}
_METHODS = {"get", "post", "put", "patch", "delete"}
_ROUTES = _METHODS | {"route", "api_route", "websocket"}
_URL_PART = re.compile(r"[<{](?:\w{1,30}(?:\([^)]{0,80}\))?:)?(\w{1,60})(?::\w{1,30})?[>}]")
_PAGE = re.compile(r"(^|\.)(render_template(_string)?|TemplateResponse|HTMLResponse)$")
_TOKEN_LIBRARY = re.compile(
    r"^(HTTP(Bearer|Basic|Digest)|OAuth2\w*Bearer|APIKey(Header|Cookie|Query)|OpenIdConnect)$"
)

_OVERRIDES = re.compile(r"(^|\.)dependency_overrides$")

Key = tuple[str, str]  # (file, name of the variable)
_ANY_DOOR = Env()
_MAX_PARTS = 200  # routers in one list
_MAX_WAYS = 20  # ways in to one router that are followed, and routers inside each other
_MAX_DECORATORS = 100  # of one function; only matters in hostile files


@dataclass
class Part:
    """An app, a blueprint or a router."""

    is_app: bool
    prefix: str = ""
    name: str = ""  # of a Flask blueprint
    checks: list[tuple[str, ast.Call]] = field(default_factory=list)  # Depends(..)
    hooks: list[tuple[str, t.Function, str]] = field(default_factory=list)  # and the call to watch
    mounts: list[Mount] = field(default_factory=list)  # each time it is included somewhere


@dataclass
class Mount:
    parent: Key
    prefix: str
    replaces: bool  # the prefix stands instead of the router's own one, not before it
    checks: list[tuple[str, ast.Call]]


Way = tuple[str, list[Key], list[tuple[str, ast.Call]]]  # prefix, routers, their Depends(..)


class Routes:
    def __init__(self, reader: Reader, checks: Checks) -> None:
        self.reader, self.checks, self.app = reader, checks, reader.app
        self.parts: dict[Key, Part] = {}
        self.hooks: list[tuple[str, t.Function, str]] = []  # for all doors
        self.loops: dict[int, tuple[str, str, list[ast.expr]]] = {}  # see _routers
        self.reader.parameters = self.parameters
        self.origins: dict[int, Sources] = {}  # of what each Depends(..) gives
        self.known_ways: dict[Key, list[Way]] = {}  # many routes share one router
        self.pages: dict[int, bool] = {}  # id of a function -> does it give a page?
        self.swapped = _swapped(self.app)
        for path, tree in self.app.trees.items():
            for node in t.everything(tree):
                if isinstance(getattr(node, "value", None), ast.Call) and isinstance(
                    node, Assignment
                ):
                    self._part(path, targets(node), node.value)
        for path, tree in self.app.trees.items():
            for node in t.everything(tree):
                if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                    self._loop(path, node)
        for path, tree in self.app.trees.items():
            for node in t.everything(tree):
                if isinstance(node, t.Function):
                    for d in node.decorator_list:
                        self._hook(path, d, path, node)
                elif isinstance(node, ast.Call) and node.args and w.last(node) in _MOUNTS:
                    self._mount(path, node)
                elif isinstance(node, ast.Call) and node.args:
                    if found := self.app.find(path, t.dotted(node.args[0])):
                        self._hook(path, node, *found)  # app.before_request(load_user)

    # The apps and routers, and how they hang together

    def _part(self, path: str, names: list[ast.expr], call: ast.Call) -> None:
        if w.last(call) in _APPS | _PARTS:
            prefix = self._prefix(path, call) or ""
            checks = _depends(path, t.keyword(call, "dependencies"))
            name = t.text_of(call.args[0]) if call.args else ""
            part = Part(w.last(call) in _APPS, prefix, name, checks)
            self.parts.update(((path, t.dotted(x)), part) for x in names)

    def _prefix(self, path: str, call: ast.Call) -> str | None:
        given = [t.keyword(call, n) for n in ("prefix", "url_prefix", "path")]
        return next((self._text(path, g) for g in given if g), None)

    def _text(self, path: str, node: ast.expr | None) -> str:
        """An address that we can't read is like a part that may be anything: "<unknown>"."""
        text = self.app.text(path, node)
        return "/<unknown>" if text is None else text

    def key(self, path: str, name: str) -> Key | None:
        """The router that `users.router` means in this file."""
        found = (path, name) if (path, name) in self.parts else self.app.trace(path, name)
        if found in self.parts:
            return found
        apps = [k for k, part in self.parts.items() if part.is_app]
        # def add_routes(app): ... in an app that has only one
        return apps[0] if len(apps) == 1 and name in ("app", "application", "current_app") else None

    def _hook(self, path: str, call: ast.expr, file: str, node: ast.AST) -> None:
        """@app.before_request, @app.middleware("http") and app.add_middleware(LoginOnly)"""
        how, watch = w.last(call), ""
        if how == "add_middleware" and isinstance(node, ast.ClassDef):
            method = self.app.method(file, node, "dispatch")
            if not method:
                return
            file, node = method
        elif how not in ("before_request", "before_app_request", "middleware"):
            return
        if not isinstance(node, t.Function):
            return
        if "middleware" in how:
            watch = (t.view_arguments(node)[1:] or ["call_next"])[0]
        func = call.func if isinstance(call, ast.Call) else call
        key = (
            self.key(path, t.dotted(getattr(func, "value", func)))
            if how != "before_app_request"
            else None
        )
        (self.parts[key].hooks if key else self.hooks).append((file, node, watch))

    def _loop(self, path: str, loop: ast.For) -> None:
        """for part in (boats, piers): app.include_router(part.router)"""
        there = path, loop.iter
        if isinstance(loop.iter, ast.Name | ast.Attribute):
            there = self.app.find(path, t.dotted(loop.iter)) or there
        calls = [n for part in loop.body for n in t.walk(part) if w.last(n) in _MOUNTS]
        for call in calls if isinstance(there[1], ast.List | ast.Tuple) else ():
            self.loops[id(call)] = (loop.target.id, there[0], there[1].elts[:_MAX_PARTS])

    def _mount(self, path: str, call: ast.Call) -> None:
        mount = w.last(call) == "mount" and len(call.args) > 1
        given = call.args[1] if mount else call.args[0]
        first, _, rest = t.dotted(given).partition(".")
        name, file, parts = self.loops.get(id(call), ("", "", []))
        if name and first == name:
            for part in parts:
                self._mount_one(path, call, mount, file, f"{t.dotted(part)}.{rest}".rstrip("."))
        else:
            self._mount_one(path, call, mount, path, t.dotted(given))

    def _mount_one(self, path: str, call: ast.Call, mount: bool, file: str, what: str) -> None:
        """`what`: the name of the router, as it is written in `file`"""
        child = self.key(file, what)
        parent = self.key(path, t.dotted(getattr(call.func, "value", call.func)))
        if parent and not child:
            if not what.endswith("StaticFiles"):
                note = f"NOT CHECKED: the addresses that {plain_name(what)} adds"
                self.reader.notes.append(note)
        if not child or not parent or child == parent:
            return
        prefix = self._text(path, call.args[0]) if mount else self._prefix(path, call)
        # Flask: the prefix at registration replaces the blueprint's own. FastAPI joins them.
        replaces = prefix is not None and "blueprint" in w.last(call)
        checks = _depends(path, t.keyword(call, "dependencies"))
        self.parts[child].mounts.append(Mount(parent, prefix or "", replaces, checks))

    def _ways(self, key: Key, below: tuple[Key, ...] = ()) -> Iterator[Way]:
        """Every way from a router up to the app. A router may be included more than once."""
        part = self.parts[key]
        below = (*below, key)
        mounts = [m for m in part.mounts if m.parent not in below] if len(below) < _MAX_WAYS else []
        if not mounts:
            yield part.prefix, [key], part.checks
        for m in mounts:
            own = "" if m.replaces else part.prefix
            for prefix, parts, checks in self._ways(m.parent, below):
                yield prefix + m.prefix + own, [key, *parts], [*part.checks, *m.checks, *checks]

    # The doors

    def doors(self) -> list[Door]:
        found = []
        hooks = [*self.hooks, *(h for part in self.parts.values() for h in part.hooks)]
        try:
            self.reader.login = Logins(self.reader).flask(hooks)
        except (TooMuchCode, RecursionError):
            self.reader.login = unsure(Reason.TOO_MUCH, *next(iter(self.app.trees.items())))
        for path, tree in self.app.trees.items():
            for node in t.everything(tree):
                if isinstance(node, t.Function):
                    # A decorator above @app.route wraps too late: Flask already has the open
                    # function. So only those below it count, and we start with the lowest.
                    below, routes = [], []
                    for d in reversed(node.decorator_list):
                        if _is_route(d):
                            routes.append((d, below))
                        elif len(below) <= _MAX_DECORATORS:
                            below = [d, *below]
                    for d, checks in reversed(routes):
                        found += self._door(path, node, d, checks)
                elif isinstance(node, ast.ClassDef):
                    for d in filter(_is_route, node.decorator_list):
                        found += self._class(path, node, d)
                elif w.last(node) in _OTHER_ROUTES:
                    note = f"NOT CHECKED: addresses that {path} adds in another way"
                    self.reader.notes.append(note)
        return found

    def _class(self, path: str, node: ast.ClassDef, route: ast.Call) -> list[Door]:
        """Flask-RESTX: @api.route("/boats") class Boats(Resource): def get(self): .."""
        found = []
        every = self.app.member(path, node, "method_decorators")
        shared = getattr(every[1], "elts", [every[1]]) if every else []
        for name in ("get", "post", "put", "patch", "delete"):
            if method := self.app.method(path, node, name):
                # The same as @api.get("/boats") above that method
                func = ast.Attribute(route.func.value, name, ast.Load())
                one = ast.copy_location(ast.Call(func, route.args, route.keywords), route)
                found += self._door(*method, one, [*method[1].decorator_list, *shared])
        return found

    def _door(
        self, path: str, function: t.Function, route: ast.Call, decorators: list[ast.expr]
    ) -> list[Door]:
        key = self.key(path, t.dotted(route.func.value))
        text = self.app.text(path, route.args[0] if route.args else t.keyword(route, "path"))
        if not key and not (text or "").startswith("/"):
            return []  # @mock.patch("os.remove")
        if key and key not in self.known_ways:
            self.known_ways[key] = list(islice(self._ways(key), _MAX_WAYS + 1))
        ways = self.known_ways[key] if key else [("", [], [])]
        if len(ways) > _MAX_WAYS:
            self.reader.notes.append("NOT CHECKED: a router is included in too many ways")
        found = []
        for way in ways[:_MAX_WAYS]:
            found += self._way(path, function, route, decorators, key, text, way)
        return found

    def _way(
        self,
        path: str,
        function: t.Function,
        route: ast.Call,
        decorators: list[ast.expr],
        key: Key | None,
        text: str | None,
        way: Way,
    ) -> list[Door]:
        """The doors of one route, reached in one way."""
        prefix, parts, shared = way
        checks = [*_depends(path, t.keyword(route, "dependencies")), *shared]
        hooks = [*self.hooks, *(h for k in parts for h in self.parts[k].hooks)]
        # If we don't know in which app this is, a hook of any app may protect it.
        lost = not parts or not self.parts[parts[-1]].is_app
        others = [h for p in self.parts.values() if lost and p.is_app for h in p.hooks]
        page = bool(route.keywords) and "HTMLResponse" in t.names(route)
        page = page or self._gives_page(function)
        found = []
        url = "/" + _URL_PART.sub(
            r"<\1>", (prefix + ("/<unknown>" if text is None else text))[:300]
        ).lstrip("/")
        endpoint = t.text_of(t.keyword(route, "endpoint")) or function.name
        if key and not self.parts[key].is_app:
            name = self.parts[key].name
            endpoint = f"{name}.{endpoint}" if name else ""
        for method in _methods(route):
            self.reader.next_door()
            env = Env(method)
            asked = Env(method, url, endpoint)  # for checks that look at the address
            try:
                if len(decorators) > _MAX_DECORATORS:
                    raise TooMuchCode
                kinds, doubts, own = self.parameters(path, function, env=asked)
                page_gets = kinds, doubts
                gates = [self.checks.decorator(path, d, env, page=page_gets) for d in decorators]
                gates += [self.dependency(file, d, env=asked)[0] for file, d in checks]
                gates += [self.checks.hook(*h, asked) for h in hooks]
                gates += [
                    unsure(Reason.ELSEWHERE, h[0], h[1], h[1].name)
                    for h in others
                    if self.checks.hook(*h, env) != OPEN
                ]
                story = self.reader.read(path, function, kinds, env, doubts=doubts)
                gate = both(*gates, own)
            except (TooMuchCode, RecursionError):
                gate, story = unsure(Reason.TOO_MUCH, path, function, function.name), Story()
            found.append(make_door(env, url, page, gate, story, (path, function.lineno)))
        return share_personal(found)

    def _gives_page(self, function: t.Function) -> bool:
        """Does it call something like render_template()? One function can have many addresses."""
        key = id(function)
        if key not in self.pages:
            calls = (n for n in t.walk(function) if isinstance(n, ast.Call))
            self.pages[key] = any(_PAGE.search(t.dotted(call)) for call in calls)
        return self.pages[key]

    # FastAPI's Depends

    def parameters(
        self, path: str, function: t.Function, depth: int = 0, env: Env = _ANY_DOOR
    ) -> tuple[dict, dict, Gate]:
        """What each parameter holds, what is doubtful about it, what is proven by getting it"""
        args = function.args
        every = [*args.posonlyargs, *args.args]
        defaults = [None] * (len(every) - len(args.defaults)) + args.defaults
        kinds, doubts, gates = {}, {}, []
        pairs = zip([*every, *args.kwonlyargs], [*defaults, *args.kw_defaults], strict=True)
        for arg, default in pairs:
            wanted = _depends(path, default) or self.annotated(path, arg.annotation)
            for file, call in wanted[:1]:
                found = self.dependency(file, call, arg.annotation, depth, env)
                gate, kinds[arg.arg], doubt = found
                gates.append(gate)
                self.reader.given_by[id(function), arg.arg] = self.origins.get(id(call), NOTHING)
                if doubt:
                    doubts[arg.arg] = doubt
            sent = {w.last(n) for x in (default, arg.annotation) if x for n in ast.walk(x)}
            if not wanted and sent & {"Header", "Cookie"} and w.TOKEN_WORD.search(arg.arg):
                kinds[arg.arg] = "token"
        return {name: kind for name, kind in kinds.items() if kind}, doubts, both(*gates)

    def annotated(self, path: str, node: ast.expr | None, depth: int = 0) -> list:
        """Me = Annotated[User, Depends(current_user)], and then `me: Me`"""
        found = _depends(path, node)
        if not found and isinstance(node, ast.Name | ast.Attribute) and depth < 4:
            there = self.app.find(path, t.dotted(node))
            if there and isinstance(there[1], ast.Subscript | ast.Name):
                return self.annotated(*there, depth + 1)
        return found

    def dependency(
        self,
        path: str,
        call: ast.Call,
        annotation: ast.expr | None = None,
        depth: int = 0,
        env: Env = _ANY_DOOR,
    ) -> tuple[Gate, str, Gate | None]:
        """(what is proven, what the value is, what is doubtful about the value) of Depends(x)."""
        wanted = call.args[0] if call.args else t.keyword(call, "dependency") or annotation
        if wanted is None or depth > 6:
            return unsure(Reason.CHECK, path, call), "", None
        found = self.app.find(path, t.dotted(wanted))
        if found and not isinstance(found[1], t.Function | ast.ClassDef):
            wanted = found[1]  # admin_only = require_role("admin"), bearer = HTTPBearer()
            found = self.app.find(found[0], t.dotted(wanted))
        if not found or not isinstance(found[1], t.Function | ast.ClassDef):
            if self.app.missing(path, t.dotted(wanted)):
                name = w.last(wanted)
                check = w.CHECK_NAME.search(name)
                return unsure(Reason.MISSING, path, call, name) if check else OPEN, "", None
            return *_library(path, wanted), None
        file, node = found
        filled: frozenset[str] = frozenset()
        made = isinstance(wanted, ast.Call)  # Depends(require_role("admin")): that makes the check
        if isinstance(node, ast.ClassDef):
            method = self.app.method(file, node, "__call__" if made else "__init__")
            if not method:
                return OPEN, "", None
            if made and (init := self.app.method(file, node, "__init__")):
                filled = self.checks.filled(path, init[1], wanted, "self.")
            file, node = method
        elif made:
            inner = [n for n in node.body if isinstance(n, t.Function)]
            if not inner:
                return unsure(Reason.CHECK, file, node, node.name), "", None
            filled = self.checks.filled(path, node, wanted)
            node = inner[-1]
        kinds, doubts, gate = self.parameters(file, node, depth + 1, env)
        # Most checks don't look at the address. Then they are read once for all doors.
        used = env if self.reader.asks_address(node) else Env()
        story = self.reader.read(file, node, kinds, used, filled=filled, doubts=doubts)
        proof, truthy = self.reader.proof(file, node, story), story.truthy
        if way := self.swapped.get(id(found[1])):
            proof, truthy = (g if g == OPEN else with_way_in(g, way) for g in (proof, truthy))
        self.origins[id(call)] = story.origin
        gate = both(gate, proof)
        # get_current_user() may ask for one of several roles, and each account has one.
        if w.CURRENT_USER.search(node.name) or (made and w.only_ordinary(wanted)):
            gate = for_accounts(gate)
        # A function that only reads an unchecked token doesn't find the visitor.
        unproven = story.forged and story.passes.opens is Opens.EVERYONE
        visitor = gate != OPEN and not unproven and w.CURRENT_USER.search(node.name)
        kind = "visitor" if visitor else story.kind
        # The one that knows of a second way in tells what counts for all others.
        both_ways = sorted((truthy, proof), key=lambda g: g.otherwise is None)
        doubt = next(filter(doubts_login, both_ways), None)
        return gate, kind, doubt if kind in OWN else None


# Such as app/tests/api/helpers.py: Python projects often have their tests inside the app.
_FOR_TESTS = re.compile(r"(?:^|/)(?:tests?/.+|conftest|test_\w+|\w+_test)\.py$")


def _swapped(app: PythonApp) -> dict[int, Why]:
    """app.dependency_overrides[get_current_user] = demo_diver: from then on another function says
    who the visitor is. Tests do that all the time, but this is in the app."""
    found = {}
    for path, tree in app.trees.items():
        if is_test_code(path) or _FOR_TESTS.search(path):
            continue
        for node in t.everything(tree):
            keys, line = [], getattr(node, "lineno", 1)
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Subscript) and _OVERRIDES.search(t.dotted(target)):
                        keys.append(target.slice)
                    elif _OVERRIDES.search(t.dotted(target)):
                        keys += getattr(node.value, "keys", [])
            elif isinstance(node, ast.Call) and w.last(node) == "update" and node.args:
                if _OVERRIDES.search(t.dotted(getattr(node.func, "value", None))):
                    keys += getattr(node.args[0], "keys", [])
            for key in filter(None, keys):
                if there := app.find(path, t.dotted(key)):
                    name = getattr(there[1], "name", "")
                    found[id(there[1])] = Why(Reason.WAY_IN, path, line, name)
    return found


def _library(path: str, node: ast.expr) -> tuple[Gate, str]:
    """A dependency that isn't in this repo"""
    last = w.last(node)
    if _TOKEN_LIBRARY.match(last):
        return OPEN, "token"  # it only asks that some token is there, not that it is right
    kind = "visitor" if w.CURRENT_USER.search(last) else ""
    if not w.CHECK_NAME.search(last) or "Form" in last:
        return OPEN, kind
    return unsure(Reason.LOGIN if kind else Reason.CHECK, path, node, last), kind


def _depends(path: str, node: ast.AST | None) -> list[tuple[str, ast.Call]]:
    calls = [n for n in (ast.walk(node) if node else ()) if isinstance(n, ast.Call)]
    return [(path, n) for n in calls if w.last(n) in ("Depends", "Security")]


def _is_route(d: ast.expr) -> bool:
    return isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTES


def _methods(call: ast.Call) -> list[str]:
    if w.last(call) in _METHODS | {"websocket"}:
        return [w.last(call).upper()]
    given = t.keyword(call, "methods")
    found = [t.text_of(n).upper() for n in ast.walk(given) if t.text_of(n)] if given else []
    return [m for m in dict.fromkeys(found) if m not in ("HEAD", "OPTIONS")] or ["GET"]
