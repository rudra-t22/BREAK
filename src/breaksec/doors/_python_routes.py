"""Doors of Flask and FastAPI: the functions under @app.route("/x") and @router.get("/x")."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Door
from breaksec.doors._python_app import targets
from breaksec.doors._python_checks import Checks, make_door, share_personal
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, UNSURE, Gate, both
from breaksec.doors._python_reader import Env, Reader, Story, TooMuchCode

_APPS = {"Flask", "FastAPI", "Quart", "Starlette"}
_PARTS = {"APIRouter", "Blueprint", "Api", "Namespace"}
_MOUNTS = {"include_router", "register_blueprint", "mount", "add_namespace"}
_METHODS = {"get", "post", "put", "patch", "delete"}
_ROUTES = _METHODS | {"route", "api_route", "websocket"}
_URL_PART = re.compile(r"[<{](?:\w{1,30}(?:\([^)]{0,80}\))?:)?(\w{1,60})(?::\w{1,30})?[>}]")
_PAGE = re.compile(r"(^|\.)(render_template(_string)?|TemplateResponse|HTMLResponse)$")
_TOKEN_LIBRARY = re.compile(
    r"^(HTTP(Bearer|Basic|Digest)|OAuth2\w*Bearer|APIKey(Header|Cookie|Query)|OpenIdConnect)$"
)

Key = tuple[str, str]  # (file, name of the variable)


@dataclass
class Part:
    """An app, a blueprint or a router."""

    is_app: bool
    prefix: str = ""
    name: str = ""  # of a Flask blueprint
    checks: list[tuple[str, ast.Call]] = field(default_factory=list)  # Depends(..)
    hooks: list[tuple[str, t.Function, str]] = field(default_factory=list)  # and the call to watch
    parent: Key | None = None


class Routes:
    def __init__(self, reader: Reader, checks: Checks) -> None:
        self.reader, self.checks, self.app = reader, checks, reader.app
        self.parts: dict[Key, Part] = {}
        self.hooks: list[tuple[str, t.Function, str]] = []  # for all doors
        for path, tree in self.app.trees.items():
            for node in t.everything(tree):
                if isinstance(node, ast.Assign | ast.AnnAssign) and isinstance(
                    node.value, ast.Call
                ):
                    self._part(path, node, node.value)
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

    def _part(self, path: str, node: ast.Assign | ast.AnnAssign, call: ast.Call) -> None:
        if w.last(call) in _APPS | _PARTS:
            name = t.text_of(call.args[0]) if call.args else ""
            prefix = self._prefix(path, call) or ""
            checks = _depends(path, t.keyword(call, "dependencies"))
            part = Part(w.last(call) in _APPS, prefix, name, checks)
            self.parts.update(((path, t.dotted(x)), part) for x in targets(node))

    def _prefix(self, path: str, call: ast.Call) -> str | None:
        given = [t.keyword(call, n) for n in ("prefix", "url_prefix", "path")]
        return next((self.app.text(path, g) or "" for g in given if g), None)

    def key(self, path: str, node: ast.AST) -> Key | None:
        """The router that `users.router` means in this file."""
        name = t.dotted(node)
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
        key = self.key(path, getattr(func, "value", func)) if how != "before_app_request" else None
        (self.parts[key].hooks if key else self.hooks).append((file, node, watch))

    def _mount(self, path: str, call: ast.Call) -> None:
        mount = w.last(call) == "mount" and len(call.args) > 1
        child = self.key(path, call.args[1] if mount else call.args[0])
        parent = self.key(path, getattr(call.func, "value", call.func))
        if not child or not parent or child == parent or self.parts[child].parent:
            return  # a router that is included twice is shown at its first address
        prefix = self.app.text(path, call.args[0]) if mount else self._prefix(path, call)
        part = self.parts[child]
        # Flask: the prefix at registration replaces the blueprint's own. FastAPI joins them.
        replaces = prefix is not None and "blueprint" in w.last(call)
        part.prefix = prefix if replaces else (prefix or "") + part.prefix
        part.checks += _depends(path, t.keyword(call, "dependencies"))
        part.parent = parent

    # The doors

    def doors(self) -> list[Door]:
        found = []
        for path, tree in self.app.trees.items():
            for node in t.everything(tree):
                if isinstance(node, t.Function):
                    for place, d in enumerate(node.decorator_list):
                        # A decorator above @app.route wraps too late: Flask already has the open
                        # function. So only those below it count.
                        below = [x for x in node.decorator_list[place + 1 :] if not _is_route(x)]
                        if _is_route(d):
                            found += self._door(path, node, d, d.args[:1], _methods(d), below)
                elif isinstance(node, ast.Call) and w.last(node) in (
                    "add_url_rule",
                    "add_resource",
                ):
                    found += self._added(path, node)
        return found

    def _added(self, path: str, call: ast.Call) -> Iterator[Door]:
        """api.add_resource(Boats, "/x") and app.add_url_rule("/x", view_func=Boats.as_view("y"))"""
        named = t.keyword(call, "view_func")
        views = [x for x in [*call.args, named] if x and not self.app.text(path, x)]
        urls = [x for x in call.args if self.app.text(path, x)]
        for view in views:
            there = self.app.find(path, t.dotted(view).removesuffix(".as_view"))
            if there and isinstance(there[1], t.Function):
                below = there[1].decorator_list
                yield from self._door(*there, call, urls, _methods(call), below)
            elif there and isinstance(there[1], ast.ClassDef):  # each method is a door
                below = []
                for name in ("decorators", "method_decorators"):
                    if shared := self.app.attribute(*there, name):
                        below += getattr(shared[1], "elts", [])
                for name in sorted(_METHODS):
                    if method := self.app.method(*there, name):
                        own = [*below, *method[1].decorator_list]
                        yield from self._door(*method, call, urls, [name.upper()], own)

    def _door(
        self,
        path: str,
        function: t.Function,
        route: ast.Call,
        urls: list[ast.expr],
        methods: list[str],
        decorators: list[ast.expr],
    ) -> list[Door]:
        key = self.key(path, route.func.value)
        given = urls or [t.keyword(route, "path")]
        texts = [text for u in given if (text := self.app.text(path, u)) is not None]
        if not key and not any(text.startswith("/") for text in texts):
            return []  # @mock.patch("os.remove")
        prefix, parts, checks = "", [], _depends(path, t.keyword(route, "dependencies"))
        around = key
        while around and around not in parts:
            parts.append(around)
            part = self.parts[around]
            prefix, around = part.prefix + prefix, part.parent
            checks += part.checks
        hooks = [*self.hooks, *(h for k in parts for h in self.parts[k].hooks)]
        # If we don't know in which app this is, a hook of any app may protect it.
        lost = not parts or not self.parts[parts[-1]].is_app
        others = [h for p in self.parts.values() if lost and p.is_app for h in p.hooks]
        blueprint = self.parts[key].name if key and not self.parts[key].is_app else ""
        endpoint = f"{blueprint}.{function.name}" if blueprint else function.name
        page = any(isinstance(n, ast.Call) and _PAGE.search(t.dotted(n)) for n in t.walk(function))
        page = page or "HTMLResponse" in t.names(route)
        found = []
        for text in texts or [""]:
            url = "/" + _URL_PART.sub(r"<\1>", (prefix + text)[:300]).lstrip("/")
            for method in methods:
                self.reader.next_door()
                env = Env(method)
                try:
                    gates = [self.checks.decorator(path, d, env) for d in decorators]
                    gates += [self.dependency(file, d)[0] for file, d in checks]
                    asked = Env(method, url, endpoint)  # only the hooks look at the address
                    gates += [self.checks.hook(*h, asked) for h in hooks]
                    gates += [UNSURE for h in others if self.checks.hook(*h, asked) != OPEN]
                    kinds, own = self.parameters(path, function)
                    story = self.reader.read(path, function, kinds, env)
                    gate = both(*gates, own)
                except (TooMuchCode, RecursionError):
                    gate, story = UNSURE, Story()
                if gate == OPEN and w.URL_CODE.search(url):
                    gate = UNSURE  # an invitation: only for people who have the link
                name, kind = (
                    (url, "page") if page and method == "GET" else (f"{method} {url}", "address")
                )
                found.append(make_door(name, kind, gate, [story], path, function.lineno))
        return share_personal(found)

    # FastAPI's Depends

    def parameters(self, path: str, function: t.Function, depth: int = 0) -> tuple[dict, Gate]:
        """What each parameter holds, and what is proven by getting it."""
        args = function.args
        every = [*args.posonlyargs, *args.args]
        defaults = [None] * (len(every) - len(args.defaults)) + args.defaults
        kinds, gates = {}, []
        for arg, default in zip(
            [*every, *args.kwonlyargs], [*defaults, *args.kw_defaults], strict=True
        ):
            wanted = _depends(path, default) or self.annotated(path, arg.annotation)
            for file, call in wanted[:1]:
                gate, kinds[arg.arg] = self.dependency(file, call, arg.annotation, depth)
                gates.append(gate)
            sent = {w.last(n) for x in (default, arg.annotation) if x for n in ast.walk(x)}
            if not wanted and sent & {"Header", "Cookie"} and w.TOKEN_WORD.search(arg.arg):
                kinds[arg.arg] = "token"
        return {name: kind for name, kind in kinds.items() if kind}, both(*gates)

    def annotated(self, path: str, node: ast.expr | None, depth: int = 0) -> list:
        """Me = Annotated[User, Depends(current_user)], and then `me: Me`"""
        found = _depends(path, node)
        if not found and isinstance(node, ast.Name | ast.Attribute) and depth < 4:
            there = self.app.find(path, t.dotted(node))
            if there and isinstance(there[1], ast.Subscript | ast.Name):
                return self.annotated(*there, depth + 1)
        return found

    def dependency(
        self, path: str, call: ast.Call, annotation: ast.expr | None = None, depth: int = 0
    ) -> tuple[Gate, str]:
        """(what is proven, what the value is) of Depends(x)."""
        wanted = call.args[0] if call.args else t.keyword(call, "dependency") or annotation
        if wanted is None or depth > 6:
            return UNSURE, ""
        found = self.app.find(path, t.dotted(wanted))
        if found and not isinstance(found[1], t.Function | ast.ClassDef):
            wanted = found[1]  # admin_only = require_role("admin"), bearer = HTTPBearer()
            found = self.app.find(found[0], t.dotted(wanted))
        if not found or not isinstance(found[1], t.Function | ast.ClassDef):
            return _library(wanted)
        file, node = found
        made = isinstance(wanted, ast.Call)  # Depends(require_role("admin")): that makes the check
        if isinstance(node, ast.ClassDef):
            method = self.app.method(file, node, "__call__" if made else "__init__")
            if not method:
                return OPEN, ""
            file, node = method
        elif made:
            inner = [n for n in node.body if isinstance(n, t.Function)]
            if not inner:
                return UNSURE, ""
            node = inner[-1]
        kinds, gate = self.parameters(file, node, depth + 1)
        story = self.reader.read(file, node, kinds)
        gate = both(gate, self.reader.proof(file, node, story))
        if gate.opens is CERTAIN.opens:
            # get_current_user() may ask for one of several roles, and each account has one.
            if w.CURRENT_USER.search(node.name) or (made and w.only_ordinary(wanted)):
                gate = LOGIN
        visitor = gate != OPEN and w.CURRENT_USER.search(node.name)
        return gate, "visitor" if visitor else story.kind


def _library(node: ast.expr) -> tuple[Gate, str]:
    """A dependency that isn't in this repo"""
    last = w.last(node)
    if _TOKEN_LIBRARY.match(last):
        return OPEN, "token"  # it only asks that some token is there, not that it is right
    if last == "current_user" and isinstance(node, ast.Call):  # fastapi-users
        options = {k.arg: getattr(k.value, "value", None) for k in node.keywords}
        gate = CERTAIN if options.get("superuser") else LOGIN
        return OPEN if options.get("optional") else gate, "visitor"
    kind = "visitor" if w.CURRENT_USER.search(last) else ""
    return UNSURE if w.CHECK_NAME.search(last) and "Form" not in last else OPEN, kind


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
