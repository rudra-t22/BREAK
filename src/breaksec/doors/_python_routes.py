"""Doors of Flask and FastAPI: the functions under @app.route("/x") and @router.get("/x")."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Door
from breaksec.doors._python_app import PythonApp
from breaksec.doors._python_checks import Checks, make_door, share_personal
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, UNSURE, Gate, both
from breaksec.doors._python_reader import Env, Reader, Story, TooMuchCode

_APPS = {"Flask", "FastAPI", "Quart", "Starlette", "APIFlask", "OpenAPI"}
_PARTS = {"APIRouter", "Blueprint", "APIBlueprint", "Api", "Namespace", "FastAPIRouter"}
_MOUNTS = {"include_router", "register_blueprint", "mount", "add_namespace", "register_api"}
_METHODS = {"get", "post", "put", "patch", "delete"}
_URL_PART = re.compile(r"[<{](?:\w{1,30}(?:\([^)]{0,80}\))?:)?(\w{1,60})(?::\w{1,30})?[>}]")
_MAX_PLACES = 5  # one router can be included under several addresses

Key = tuple[str, str]  # (file, name of the variable)


@dataclass
class Part:
    """An app, a blueprint or a router."""

    is_app: bool
    prefix: str = ""
    name: str = ""  # of a Flask blueprint
    checks: list[tuple[str, ast.expr]] = field(default_factory=list)  # Depends(..)
    hooks: list[tuple[str, t.Function, str]] = field(default_factory=list)  # and the call to watch
    parents: list[tuple[Key, str | None, list]] = field(default_factory=list)


@dataclass(frozen=True)
class Place:
    """Where a router is in the end: its address, and the parts around it."""

    prefix: str
    parts: tuple[Key, ...]
    checks: tuple
    rooted: bool


class Routes:
    def __init__(self, reader: Reader, checks: Checks) -> None:
        self.reader, self.checks, self.app = reader, checks, reader.app
        self.parts: dict[Key, Part] = {}
        self.files = [
            p
            for p, tree in self.app.trees.items()
            if any(
                m.split(".")[0].startswith(("flask", "fastapi", "quart", "starlette", "apiflask"))
                for m in self.app.imports[p].values()
            )
            or _has_routes(tree)
        ]
        self.global_hooks: list[tuple[str, t.Function, str]] = []
        for path in self.files:
            self._find_parts(path)
        for path in self.files:
            self._connect(path)

    # The apps and routers, and how they hang together

    def _find_parts(self, path: str) -> None:
        for node in t.everything(self.app.trees[path]):
            if not isinstance(node, ast.Assign | ast.AnnAssign) or not isinstance(
                node.value, ast.Call
            ):
                continue
            call = node.value
            kind = t.dotted(call.func).split(".")[-1]
            if kind not in _APPS | _PARTS:
                continue
            prefix = next(
                (v for n in ("prefix", "url_prefix", "path") if (v := t.keyword(call, n))), None
            )
            part = Part(kind in _APPS, self.app.text(path, prefix) or "")
            part.name = t.text_of(call.args[0]) if call.args else ""
            part.checks = _listed(path, t.keyword(call, "dependencies"))
            for target in getattr(node, "targets", None) or [node.target]:
                self.parts[path, t.dotted(target)] = part

    def key(self, path: str, node: ast.AST) -> Key | None:
        """The router that `users.router` means in this file."""
        name = t.dotted(node)
        if (path, name) in self.parts:
            return path, name
        found = self.app.trace(path, name)
        if found in self.parts:
            return found
        if found[0] and not found[1]:  # include_router(users): the module itself
            return (found[0], "router") if (found[0], "router") in self.parts else None
        apps = [k for k, part in self.parts.items() if part.is_app]
        # def add_routes(app): ... in an app that has only one
        return apps[0] if len(apps) == 1 and name in ("app", "application", "current_app") else None

    def _connect(self, path: str) -> None:
        tree = self.app.trees[path]
        for node in t.everything(tree):
            if isinstance(node, t.Function):
                for d in node.decorator_list:
                    self._hook(path, t.dotted(d), d, node)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                last = node.func.attr
                if last in _MOUNTS and node.args:
                    self._mount(path, node, last)
                elif (
                    last in ("before_request", "before_app_request", "add_middleware") and node.args
                ):
                    found = self.app.find(path, t.dotted(node.args[0]))
                    if found and last != "add_middleware" and isinstance(found[1], t.Function):
                        self._hook(path, t.dotted(node.func), node.func, found[1], found[0])
                    elif found and isinstance(found[1], ast.ClassDef):
                        for name in ("dispatch", "__call__"):
                            if method := self.app.method(*found, name):
                                watch = "call_next" if name == "dispatch" else "self.app"
                                self._add_hook(path, node.func.value, (*method, watch))
                                break

    def _hook(
        self, path: str, name: str, node: ast.expr, function: t.Function, file: str = ""
    ) -> None:
        last = name.split(".")[-1]
        owner = node.func if isinstance(node, ast.Call) else node
        owner = owner.value if isinstance(owner, ast.Attribute) else owner
        if last == "before_app_request":
            self.global_hooks.append((file or path, function, ""))
        elif last == "before_request":
            self._add_hook(path, owner, (file or path, function, ""))
        elif last == "middleware":
            self._add_hook(
                path, owner, (path, function, (t.view_arguments(function)[1:] or ["call_next"])[0])
            )

    def _add_hook(self, path: str, owner: ast.expr, hook: tuple) -> None:
        key = self.key(path, owner)
        if key:
            self.parts[key].hooks.append(hook)
        else:
            self.global_hooks.append(hook)

    def _mount(self, path: str, call: ast.Call, how: str) -> None:
        given = call.args[1] if how == "mount" and len(call.args) > 1 else call.args[0]
        child, parent = self.key(path, given), self.key(path, call.func.value)
        if not child:
            return  # for bp in blueprints: app.register_blueprint(bp)
        prefix = next(
            (v for n in ("prefix", "url_prefix", "path") if (v := t.keyword(call, n))), None
        )
        prefix = call.args[0] if how == "mount" else prefix
        text = None if prefix is None else self.app.text(path, prefix) or ""
        parent = parent or (path, t.dotted(call.func.value))
        if parent not in self.parts:
            self.parts[parent] = Part(True)
        if parent != child:
            self.parts[child].parents.append(
                (parent, text, _listed(path, t.keyword(call, "dependencies")))
            )

    def places(self, key: Key, seen: tuple[Key, ...] = ()) -> list[Place]:
        part = self.parts[key]
        if key in seen or len(seen) > 8:
            return []
        if part.is_app and not part.parents:
            return [Place(part.prefix, (key,), tuple(part.checks), True)]
        found = []
        for parent, prefix, checks in part.parents[:_MAX_PLACES]:
            # Flask: the prefix at registration replaces the blueprint's own. FastAPI joins them.
            replaces = prefix is not None and self.is_flask(key)
            own = prefix if replaces else (prefix or "") + part.prefix
            for place in self.places(parent, (*seen, key))[:_MAX_PLACES]:
                found.append(
                    Place(
                        place.prefix + own,
                        (key, *place.parts),
                        (*place.checks, *checks, *part.checks),
                        place.rooted,
                    )
                )
        return found[:_MAX_PLACES] or [Place(part.prefix, (key,), tuple(part.checks), False)]

    def is_flask(self, key: Key) -> bool:
        found = self.app.imports.get(key[0], {}).get("Blueprint", "")
        return bool(found) and "Router" not in key[1]

    # The doors

    def doors(self) -> list[Door]:
        found = []
        for path in self.files:
            for node in t.everything(self.app.trees[path]):
                if isinstance(node, t.Function):
                    found += self._function(path, node)
                elif isinstance(node, ast.ClassDef):
                    for d in node.decorator_list:  # @blp.route("/x") class Orders(MethodView)
                        if isinstance(d, ast.Call) and t.dotted(d).endswith(".route") and d.args:
                            if key := self.key(path, d.func.value):
                                url = self.app.text(path, d.args[0]) or ""
                                found += self._class(path, (path, node), key, url)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    found += self._added(path, node)
        return found

    def _function(self, path: str, function: t.Function) -> list[Door]:
        found = []
        for place, d in enumerate(function.decorator_list):
            if not isinstance(d, ast.Call) or not isinstance(d.func, ast.Attribute):
                continue
            how = d.func.attr
            if how not in _METHODS | {"route", "api_route", "websocket"}:
                continue
            url = self.app.text(
                path, d.args[0] if d.args else t.keyword(d, "path") or t.keyword(d, "rule")
            )
            key = self.key(path, d.func.value)
            if url is None and not key or (not key and not (url or "").startswith("/")):
                continue  # @mock.patch("os.remove")
            methods = _methods(d, "GET") if how in ("route", "api_route") else [how.upper()]
            # A decorator above @app.route wraps too late: Flask already has the open function.
            inner = function.decorator_list[place + 1 :]
            inner = [i for i in inner if not self._is_route(path, i)]
            found += self._door(path, function, key, url or "", methods, inner, d)
        return found

    def _is_route(self, path: str, d: ast.expr) -> bool:
        return isinstance(d, ast.Call) and t.dotted(d).split(".")[-1] in _METHODS | {
            "route",
            "api_route",
        }

    def _added(self, path: str, call: ast.Call) -> list[Door]:
        """app.add_url_rule("/x", view_func=f), api.add_resource(X, "/x") and add_api_route"""
        how = call.func.attr
        if how not in ("add_url_rule", "add_api_route", "add_resource") or not call.args:
            return []
        key = self.key(path, call.func.value)
        if how == "add_resource":
            views, urls = [call.args[0]], call.args[1:]
        else:
            views = [t.keyword(call, "view_func") or t.keyword(call, "endpoint"), *call.args[1:]]
            urls = call.args[:1]
        found = []
        for view in views:
            if isinstance(view, ast.Call) and t.dotted(view).endswith(".as_view"):
                view = view.func.value
            there = (
                self.app.find(path, t.dotted(view)) if view is not None and t.dotted(view) else None
            )
            if not there:
                continue
            for url in [self.app.text(path, u) or "" for u in urls]:
                if isinstance(there[1], ast.ClassDef):
                    found += self._class(path, there, key, url)
                elif isinstance(there[1], t.Function):
                    found += self._door(
                        there[0],
                        there[1],
                        key,
                        url,
                        _methods(call, "GET"),
                        there[1].decorator_list,
                        call,
                    )
            break
        return found

    def _class(self, path: str, there: tuple, key: Key | None, url: str) -> list[Door]:
        """A MethodView or Resource: each of its methods is a door."""
        file, node = there
        shared = [(f, d) for f, d in _class_decorators(self.app, file, node)]
        found = []
        for name in sorted(_METHODS):
            if method := self.app.method(file, node, name):
                found += self._door(
                    *method, key, url, [name.upper()], method[1].decorator_list, None, shared
                )
        return found

    def _door(
        self,
        path: str,
        function: t.Function,
        key: Key | None,
        url: str,
        methods: list[str],
        decorators: list[ast.expr],
        call: ast.Call | None,
        shared: list = (),
    ) -> list[Door]:
        places = self.places(key) if key else [Place("", (), (), False)]
        found = []
        for place in places:
            address = _clean(place.prefix + url)
            blueprint = self.parts[key].name if key and not self.parts[key].is_app else ""
            endpoint = f"{blueprint}.{function.name}" if blueprint else function.name
            for method in methods:
                env = Env(method, address, endpoint)
                name = f"{method} {address}"
                kind = "address"
                if method == "GET" and _is_page(function):
                    name, kind = address, "page"
                self.reader.next_door()
                try:
                    gate = self._gate(place, path, decorators, shared, call, env)
                    env = Env(method)
                    kinds, own = self.parameters(path, function, env)
                    for word in _URL_PART.findall(address):
                        if w.URL_CODE.search(word):
                            kinds.setdefault(word, "code")
                    story = self.reader.read(path, function, kinds, env)
                    gate = both(gate, own)
                except (TooMuchCode, RecursionError):
                    gate, story = UNSURE, Story()
                found.append(make_door(name, kind, gate, [story], path, function.lineno))
        return share_personal(found)

    def _gate(self, place: Place, path: str, decorators, shared, call, env: Env) -> Gate:
        asked, env = env, Env(env.method)  # only the hooks look at the address
        gates = [self.checks.decorator(path, d, env) for d in decorators]
        gates += [self.checks.decorator(file, d, env) for file, d in shared]
        listed = [*place.checks, *_listed(path, t.keyword(call, "dependencies") if call else None)]
        gates += [self.dependency(file, d, env)[0] for file, d in listed]
        hooks = [h for key in place.parts for h in self.parts[key].hooks]
        gates += [self.run_hook(h, asked) for h in [*hooks, *self.global_hooks]]
        if not place.rooted:  # we don't know in which app this is
            others = [h for part in self.parts.values() if part.is_app for h in part.hooks]
            others = [self.run_hook(h, asked) for h in others]
            gates += [UNSURE for g in others if g != OPEN]
        return both(*gates)

    def run_hook(self, hook: tuple[str, t.Function, str], env: Env) -> Gate:
        path, function, watch = hook
        if watch:
            return self.checks.around(path, function, env, watch)
        return self.checks.hook(path, function, env)

    # FastAPI's Depends

    def parameters(
        self, path: str, function: t.Function, env: Env, depth: int = 0
    ) -> tuple[dict, Gate]:
        """What each parameter holds, and what is proven by getting it."""
        args = function.args
        defaults = [None] * (len(args.args) + len(args.posonlyargs) - len(args.defaults))
        pairs = [*zip([*args.posonlyargs, *args.args], [*defaults, *args.defaults], strict=True)]
        pairs += zip(args.kwonlyargs, args.kw_defaults, strict=True)
        kinds, gates = {}, []
        for arg, default in pairs:
            wanted = [(path, d) for d in _depends(default)]
            wanted = wanted or self.annotated(path, arg.annotation)
            for file, call in wanted[:1]:
                gate, kind = self.dependency(file, call, env, arg.annotation, depth)
                gates.append(gate)
                if kind:
                    kinds[arg.arg] = kind
            if not wanted:
                texts = [default, arg.annotation]
                sent = any(
                    isinstance(n, ast.Call) and t.dotted(n).split(".")[-1] in ("Header", "Cookie")
                    for x in texts
                    if x
                    for n in ast.walk(x)
                )
                if sent and w.TOKEN_WORD.search(arg.arg):
                    kinds[arg.arg] = "token"
        return kinds, both(*gates)

    def annotated(
        self, path: str, node: ast.expr | None, depth: int = 0
    ) -> list[tuple[str, ast.Call]]:
        """Me = Annotated[User, Depends(current_user)], and then `me: Me`"""
        if node is None or depth > 3:
            return []
        if found := _depends(node):
            return [(path, d) for d in found]
        if isinstance(node, ast.Name | ast.Attribute):
            there = self.app.find(path, t.dotted(node))
            if there and isinstance(there[1], ast.Subscript | ast.Name):
                return self.annotated(*there, depth + 1)
        return []

    def dependency(
        self,
        path: str,
        call: ast.expr,
        env: Env,
        annotation: ast.expr | None = None,
        depth: int = 0,
    ) -> tuple[Gate, str]:
        """(what is proven, what the value is) of Depends(x)."""
        if not isinstance(call, ast.Call) or depth > 6:
            return (UNSURE if depth > 6 else OPEN), ""
        wanted = call.args[0] if call.args else t.keyword(call, "dependency") or annotation
        if wanted is None:
            return OPEN, ""
        name = t.dotted(wanted)
        found = self.app.find(path, name) if name else None
        made = isinstance(wanted, ast.Call)  # Depends(require_role("admin"))
        if found and not isinstance(found[1], t.Function | ast.ClassDef):
            value = found[1]  # get_user = fastapi_users.current_user(), bearer = HTTPBearer()
            maker = (
                self.app.find(found[0], t.dotted(value)) if isinstance(value, ast.Call) else None
            )
            if not maker:
                return self.library(value)
            found, made, wanted = maker, True, value
        if not found:
            return self.library(wanted)
        file, node = found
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
        kinds, gate = self.parameters(file, node, env, depth + 1)
        story = self.reader.read(file, node, kinds, env)
        total = both(gate, story.passes)
        if self.reader.named_like_a_check(name.split(".")[-1], node, story) and total == OPEN:
            total = UNSURE
        if made and total.opens is CERTAIN.opens and isinstance(wanted, ast.Call):
            given = {t.text_of(n).lower() for a in ast.walk(wanted) for n in [a]} - {""}
            if given and given <= w.ORDINARY_ROLES:
                total = LOGIN
        if t.dotted(call).endswith("Security") and t.keyword(call, "scopes") and total == LOGIN:
            total = UNSURE
        kind = story.kind
        if not kind and total.opens is not OPEN.opens and w.CURRENT_USER.search(node.name):
            kind = "visitor"
        return total, kind

    def library(self, node: ast.expr) -> tuple[Gate, str]:
        name = t.dotted(node)
        last = name.split(".")[-1]
        if re.match(
            r"^(HTTP(Bearer|Basic|Digest)|OAuth2(?!PasswordRequestForm)\w*|APIKey(Header|Cookie|Query)|OpenIdConnect)$",
            last,
        ):
            return OPEN, "token"  # it only asks that some token is there, not that it is right
        if last == "current_user" and isinstance(node, ast.Call):  # fastapi-users
            options = {k.arg: getattr(k.value, "value", None) for k in node.keywords}
            if options.get("optional"):
                return OPEN, "visitor"
            return (CERTAIN if options.get("superuser") else LOGIN), "visitor"
        if w.CURRENT_USER.search(last):
            return UNSURE, "visitor"
        return (UNSURE if w.CHECK_NAME.search(last) else OPEN), ""


def _has_routes(tree: ast.Module) -> bool:
    return any(t.routes(f) for f in t.functions(tree) if f.decorator_list)


def _depends(node: ast.AST | None) -> list[ast.Call]:
    return [
        n
        for n in (ast.walk(node) if node else ())
        if isinstance(n, ast.Call) and t.dotted(n).split(".")[-1] in ("Depends", "Security")
    ]


def _listed(path: str, node: ast.expr | None) -> list[tuple[str, ast.expr]]:
    return [(path, d) for d in _depends(node)]


def _methods(call: ast.Call, default: str) -> list[str]:
    given = t.keyword(call, "methods")
    found = [t.text_of(n).upper() for n in ast.walk(given) if t.text_of(n)] if given else []
    return [m for m in dict.fromkeys(found) if m not in ("HEAD", "OPTIONS")] or [default]


def _class_decorators(app: PythonApp, path: str, node: ast.ClassDef) -> list[tuple[str, ast.expr]]:
    """decorators = [login_required] in a MethodView, method_decorators in Flask-RESTful"""
    found = []
    for name in ("decorators", "method_decorators"):
        there = app.attribute(path, node, name)
        if there and isinstance(there[1], ast.List | ast.Tuple):
            found += [(there[0], d) for d in there[1].elts]
    return found


def _is_page(function: t.Function) -> bool:
    """Does it answer with HTML? Then people know it as a page."""
    return any(
        isinstance(n, ast.Call)
        and re.search(
            r"(^|\.)(render_template|render_template_string|TemplateResponse|HTMLResponse)$",
            t.dotted(n),
        )
        for n in t.walk(function)
    ) or any("HTMLResponse" in t.names(d) for d in function.decorator_list)


def _clean(url: str) -> str:
    """/items/<int:item_id> and /items/{item_id:int} -> /items/<item_id>"""
    url = _URL_PART.sub(r"<\1>", url[:300])
    return "/" + re.sub(r"/{2,}", "/", url).lstrip("/")
