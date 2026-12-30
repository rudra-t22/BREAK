"""Doors of Django: every address in urls.py, also of Django REST framework."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Door, Opens
from breaksec.doors._python_checks import Checks, make_door, share_personal
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, UNSURE, Gate, both, either
from breaksec.doors._python_reader import Act, Env, Reader, Story, TooMuchCode

_MAX_ADDRESSES = 5_000  # urls.py files that include each other could give endless ones
_PATHS = {"path", "re_path", "url"}
_READ_METHODS = ("GET",)
# What the ready-made views do: class -> {method: what happens}
_WRITES = {Does.CHANGES, Does.DELETES}
_READ, _SHOW, _CHANGE, _DELETE = Does.READS, Does.SHOWS, Does.CHANGES, Does.DELETES
_VIEWS = {
    "ListView": {"GET": _READ},
    "DetailView": {"GET": _READ},
    "ArchiveIndexView": {"GET": _READ},
    "CreateView": {"GET": _SHOW, "POST": _CHANGE},
    "UpdateView": {"GET": _READ, "POST": _CHANGE},
    "DeleteView": {"GET": _READ, "POST": _DELETE},
    "FormView": {"GET": _SHOW, "POST": _SHOW},
    "TemplateView": {"GET": _SHOW},
    "RedirectView": {"GET": _SHOW},
    "ListAPIView": {"GET": _READ},
    "RetrieveAPIView": {"GET": _READ},
    "CreateAPIView": {"POST": _CHANGE},
    "UpdateAPIView": {"PUT": _CHANGE},
    "DestroyAPIView": {"DELETE": _DELETE},
    "ListCreateAPIView": {"GET": _READ, "POST": _CHANGE},
    "RetrieveUpdateAPIView": {"GET": _READ, "PUT": _CHANGE},
    "RetrieveDestroyAPIView": {"GET": _READ, "DELETE": _DELETE},
    "RetrieveUpdateDestroyAPIView": {"GET": _READ, "PUT": _CHANGE, "DELETE": _DELETE},
    "LoginView": {"GET": _SHOW},
    "LogoutView": {"POST": _SHOW},
    "PasswordResetView": {"GET": _SHOW},
    "PasswordChangeView": {"POST": _CHANGE},
}
# The parts of a view set, and the address and method that each of them gets.
_ACTIONS = {
    "list": ("GET", False, _READ, "ListModelMixin"),
    "create": ("POST", False, _CHANGE, "CreateModelMixin"),
    "retrieve": ("GET", True, _READ, "RetrieveModelMixin"),
    "update": ("PUT", True, _CHANGE, "UpdateModelMixin"),
    "destroy": ("DELETE", True, _DELETE, "DestroyModelMixin"),
}
_REST = re.compile(r"APIView$|ViewSet$|ModelMixin$")
# A class of Django that doesn't call the mixins that are written after it.
_LAST = re.compile(r"View$|ViewSet$")
_STEPS_READ = ("get_queryset", "get_object", "get_context_data", "dispatch", "initial", "setup")
_STEPS_WRITE = ("form_valid", "perform_create", "perform_update", "perform_destroy", "delete_model")
_LOGIN_ONLY = {"LoginRequiredMixin", "IsAuthenticated", "AccessMixin"}
_CERTAIN = {
    "PermissionRequiredMixin",
    "IsAdminUser",
    "StaffuserRequiredMixin",
    "SuperuserRequiredMixin",
}
_CERTAIN |= {
    "GroupRequiredMixin",
    "StaffRequiredMixin",
    "HasAPIKey",
    "MultiplePermissionsRequiredMixin",
}
_HARMLESS = {"django.conf.urls.i18n", "debug_toolbar.urls", "django_browser_reload.urls"}
_GROUP = re.compile(r"\(\?P?<(\w{1,60})>(?:[^()]|\([^()]{0,200}\)){0,300}\)")


@dataclass(frozen=True)
class Address:
    url: str
    name: str
    path: str  # of the urls.py file
    line: int
    view: ast.expr | None
    gates: tuple[ast.expr, ...] = ()  # decorators in urls.py
    detail: str = ""  # of a view set: which action


class Django:
    def __init__(self, reader: Reader, checks: Checks) -> None:
        self.reader, self.checks, self.app = reader, checks, reader.app
        self.notes: list[str] = []
        self.settings: dict[str, list[tuple[str, ast.expr]]] = {}
        self.seen: set[str] = set()  # urls.py files that are included somewhere
        self.count = 0
        for path, tree in self.app.trees.items():
            if "settings" in path:
                self._settings(path, tree)
        self.middleware = list(self._middleware())
        self.login_everywhere = any(
            name == "LoginRequiredMiddleware" for name, _ in self.middleware
        )

    def _settings(self, path: str, tree: ast.Module) -> None:
        for node in t.everything(tree):
            if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign) and node.value:
                target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                if name := t.dotted(target):
                    self.settings.setdefault(name, []).append((path, node.value))

    def _middleware(self) -> Iterator[tuple[str, tuple | None]]:
        """(name, the app's own class or function). The ones of Django itself are names only."""
        names = {
            t.text_of(n): None
            for key in ("MIDDLEWARE", "MIDDLEWARE_CLASSES")
            for _, value in self.settings.get(key, [])
            for n in ast.walk(value)
        }
        for full in filter(None, names):
            module, _, name = full.rpartition(".")
            file = self.app.module_file(module)
            node = self.app.values.get(file, {}).get(name) if file else None
            if full.startswith("django.contrib.auth.") or node is None:
                yield name if full.startswith("django.") else f"other {name}", None
            else:
                yield f"own {name}", (file, node)

    # Which addresses are there?

    def doors(self) -> list[Door]:
        files = [p for p in self.app.trees if "urlpatterns" in self.app.values[p]]
        roots = [
            file
            for _, value in self.settings.get("ROOT_URLCONF", [])
            if (file := self.app.module_file(t.text_of(value)))
        ]
        found = [a for file in dict.fromkeys(roots) for a in self._file(file, "")]
        # The others: apps in a repo without settings, and files that BREAK did not see included.
        included = self._included(files)
        for file in files:
            if file not in self.seen and file not in included:
                found += self._file(file, "")
        for file in files:
            if file not in self.seen:
                found += self._file(file, "")
        doors = []
        for address in dict.fromkeys(found):
            self.reader.next_door()
            try:
                doors += self._doors(address)
            except (TooMuchCode, RecursionError):
                doors.append(self._unknown(address))
        if lost := [p for p in self.app.trees if p not in self.seen and self._has_paths(p)]:
            self.notes.append(
                f"NOT CHECKED: addresses in {len(lost)} Python files, such as {lost[0]}"
            )
        return doors

    def _has_paths(self, path: str) -> bool:
        """Addresses that are made in another way than with a list called urlpatterns"""
        return any(
            isinstance(n, ast.Call)
            and t.dotted(n.func) in _PATHS
            and len(n.args) > 1
            and self.app.library_name(path, t.dotted(n.func)).startswith("django.")
            for n in t.everything(self.app.trees[path])
        )

    def _included(self, files: list[str]) -> set[str]:
        found = set()
        for path in files:
            for node in t.everything(self.app.trees[path]):
                if isinstance(node, ast.Call) and t.dotted(node.func) == "include" and node.args:
                    if file := self._module(path, node.args[0]):
                        found.add(file)
        return found - {None}

    def _module(self, path: str, node: ast.expr) -> str | None:
        """The file in include("shop.urls") or include(shop.urls)."""
        if isinstance(node, ast.Tuple) and node.elts:
            node = node.elts[0]
        if text := t.text_of(node):
            return self.app.module_file(text, path)
        name = t.dotted(node)
        file, rest = self.app.trace(path, name) if name else ("", "x")
        return file if file and not rest else None

    def _file(self, path: str, prefix: str, depth: int = 0) -> Iterator[Address]:
        self.seen.add(path)
        for node in self._values(path, "urlpatterns"):
            yield from self._patterns(path, node, prefix, depth)

    def _values(self, path: str, name: str) -> Iterator[ast.expr]:
        """All values that are given to this variable, also with += and append."""
        for node in t.everything(self.app.trees[path]):
            if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign) and node.value:
                target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                if t.dotted(target) == name:
                    yield node.value
            elif isinstance(node, ast.Call) and node.args:
                if t.dotted(node.func) in (f"{name}.append", f"{name}.extend"):
                    yield node.args[0]

    def _patterns(self, path: str, node: ast.expr, prefix: str, depth: int) -> Iterator[Address]:
        self.count += 1
        if depth > 12 or self.count > _MAX_ADDRESSES:
            return
        if isinstance(node, ast.List | ast.Tuple):
            for item in node.elts:
                yield from self._patterns(path, item, prefix, depth + 1)
        elif isinstance(node, ast.BinOp):
            yield from self._patterns(path, node.left, prefix, depth + 1)
            yield from self._patterns(path, node.right, prefix, depth + 1)
        elif isinstance(node, ast.IfExp):
            yield from self._patterns(path, node.body, prefix, depth + 1)
        elif isinstance(node, ast.Starred):
            yield from self._patterns(path, node.value, prefix, depth + 1)
        elif isinstance(node, ast.Attribute) and node.attr == "urls":
            yield from self._router(path, node.value, prefix)
        elif isinstance(node, ast.Name):
            file, name = self.app.trace(path, node.id)
            if file and name != "urlpatterns" or file != path:
                for value in self._values(file, name) if file else ():
                    yield from self._patterns(file, value, prefix, depth + 1)
        elif isinstance(node, ast.Call):
            yield from self._call(path, node, prefix, depth)

    def _call(self, path: str, node: ast.Call, prefix: str, depth: int) -> Iterator[Address]:
        name = t.dotted(node.func).split(".")[-1]
        if name in ("i18n_patterns", "format_suffix_patterns", "decorator_include"):
            for value in node.args:
                yield from self._patterns(path, value, prefix, depth + 1)
        elif name in _PATHS and node.args:
            url = prefix + _clean(self.app.text(path, node.args[0]) or "")
            view = node.args[1] if len(node.args) > 1 else t.keyword(node, "view")
            label = t.text_of(t.keyword(node, "name"))
            if isinstance(view, ast.Call) and t.dotted(view.func).endswith("include") and view.args:
                yield from self._include(path, view.args[0], url, depth, node.lineno)
            elif (
                t.dotted(view).endswith(("site.urls", "admin.urls")) if view is not None else False
            ):
                yield Address(url, "admin", path, node.lineno, None, detail="admin")
            elif isinstance(view, ast.Attribute) and view.attr == "urls":
                yield from self._router(path, view.value, url)
            else:
                gates = []
                while isinstance(view, ast.Call) and not t.dotted(view.func).endswith("as_view"):
                    gates.append(view.func)  # login_required(View.as_view())
                    view = view.args[0] if view.args else None
                yield Address(url, label, path, node.lineno, view, tuple(gates))

    def _include(
        self, path: str, node: ast.expr, url: str, depth: int, line: int
    ) -> Iterator[Address]:
        if isinstance(node, ast.Tuple) and node.elts:  # include((patterns, "shop"))
            node = node.elts[0]
        if file := self._module(path, node):
            yield from self._file(file, url, depth + 1)
        elif t.text_of(node) == "django.contrib.auth.urls":
            for name in ("login", "logout", "password_change", "password_reset"):
                yield Address(f"{url}{name}/", name, path, line, None, detail=name)
        elif t.text_of(node) == "rest_framework.urls":
            yield Address(f"{url}login/", "login", path, line, None, detail="login")
        elif (
            isinstance(node, ast.Attribute)
            and node.attr == "urls"
            and self._registered(path, node.value)
        ):
            yield from self._router(path, node.value, url)
        elif isinstance(node, ast.Name | ast.List | ast.BinOp):
            yield from self._patterns(path, node, url, depth + 1)
        else:
            package = re.sub(r"[^\w.]", "", t.text_of(node) or t.dotted(node))[:60]
            note = f"NOT CHECKED: the addresses that {package or 'another package'} adds"
            if note not in self.notes and package not in _HARMLESS:
                self.notes.append(note)

    # Django REST framework's routers

    def _registered(self, path: str, router: ast.expr) -> list[tuple[str, ast.Call]]:
        file, name = self.app.trace(path, t.dotted(router))
        return [
            (file, node)
            for node in (t.everything(self.app.trees[file]) if file else ())
            if isinstance(node, ast.Call)
            and t.dotted(node.func) == f"{name}.register"
            and len(node.args) > 1
        ]

    def _router(self, path: str, router: ast.expr, prefix: str) -> Iterator[Address]:
        for file, call in self._registered(path, router):
            url = f"{prefix}{_clean(self.app.text(file, call.args[0]) or '')}/"
            there = self.app.find(file, t.dotted(call.args[1]))
            if not there or not isinstance(there[1], ast.ClassDef):
                yield Address(url, "", file, call.lineno, call.args[1])
                continue
            for name, detail in self._actions(*there):
                yield Address(
                    url + ("<id>/" if detail else ""), "", file, call.lineno, call.args[1], (), name
                )

    def _actions(self, path: str, node: ast.ClassDef) -> list[tuple[str, bool]]:
        """The actions that this view set has: (name, is it about one row)."""
        parents = self.app.parents(path, node)
        names = {n if isinstance(n, str) else n.name for _, n in parents}
        found = []
        for name, (_, detail, _, mixin) in _ACTIONS.items():
            ready = "ModelViewSet" in names or mixin in names
            ready = ready or ("ReadOnlyModelViewSet" in names and name in ("list", "retrieve"))
            if ready or self.app.method(path, node, name):
                found.append((name, detail))
        for _, item in parents:
            for part in getattr(item, "body", []):
                if isinstance(part, t.Function) and _extra(part) and part.name not in dict(found):
                    detail = t.keyword(_extra(part), "detail")
                    found.append((part.name, bool(getattr(detail, "value", False))))
        return found

    # Who can open them?

    def _unknown(self, address: Address) -> Door:
        return Door(
            "/" + address.url.lstrip("/"),
            "page",
            Opens.UNSURE,
            Does.SHOWS,
            address.path,
            address.line,
        )

    def _doors(self, a: Address) -> list[Door]:
        a = replace(a, url="/" + a.url.lstrip("/"))
        if a.view is None or a.detail == "admin":
            return [self._ready_made(a)]
        name = t.dotted(a.view)
        there = self.app.find(a.path, name.removesuffix(".as_view")) if name else None
        if not there:
            last = name.removesuffix(".as_view").split(".")[-1]
            gate = self._gates(a, Env("GET", a.url, a.name))
            if last in _VIEWS and not self.app.trace(a.path, name)[0]:  # auth_views.LoginView
                if last.startswith("PasswordChange"):
                    gate = both(gate, LOGIN)
                    return [Door(a.url, "page", gate.opens, _CHANGE, a.path, a.line, True)]
                keywords = a.view if isinstance(a.view, ast.Call) else ast.Call(a.view, [], [])
                named = t.dotted(
                    t.keyword(keywords, "queryset") or t.keyword(keywords, "model") or ast.Name("")
                )
                does = _READ if named else max(_VIEWS[last].values(), key=list(Does).index)
                return [Door(a.url, "page", gate.opens, does, a.path, a.line)]
            if last in ("serve", "TokenObtainPairView", "TokenRefreshView", "obtain_auth_token"):
                return [Door(a.url, "address", gate.opens, _SHOW, a.path, a.line)]
            return [self._unknown(a)]
        path, node = there
        if isinstance(node, t.Function):
            return self._function(a, path, node)
        if isinstance(node, ast.ClassDef):
            return self._class(a, path, node)
        return [self._unknown(a)]

    def _ready_made(self, a: Address) -> Door:
        if a.detail == "admin":  # Django's admin site only lets staff in
            return Door(a.url, "page", Opens.CERTAIN, _DELETE, a.path, a.line)
        if a.detail == "password_change":
            return Door(a.url, "page", Opens.ACCOUNT, _CHANGE, a.path, a.line, True)
        if a.detail:
            return Door(a.url, "page", Opens.EVERYONE, _SHOW, a.path, a.line)
        return self._unknown(a)

    def _gates(self, a: Address, env: Env, exempt: bool = False) -> Gate:
        """The middleware, and the decorators in urls.py."""
        gates = [self.checks.decorator(a.path, g, env) for g in a.gates]
        for name, own in self.middleware:
            if name == "LoginRequiredMiddleware":
                gates.append(OPEN if exempt or _signs_in(a) else LOGIN)
            elif own is None:
                asks = re.search(r"(?i)login_?required|require_?login", name)
                gates.append(UNSURE if asks and not exempt else OPEN)
            else:
                gates.append(self._own_middleware(own, env))
        return both(*gates)

    def _own_middleware(self, own: tuple, env: Env) -> Gate:
        path, node = own
        if isinstance(node, ast.ClassDef):
            gates = []
            if call := self.app.method(path, node, "__call__"):
                gates.append(self.checks.around(*call, env, "self.get_response"))
            for name in ("process_request", "process_view"):
                if method := self.app.method(path, node, name):
                    gates.append(self.checks.hook(*method, env))
            return both(*gates)
        inner = [n for n in getattr(node, "body", []) if isinstance(n, t.Function)]
        if not inner:
            return OPEN
        watch = (t.view_arguments(node) or ["get_response"])[0]
        return self.checks.around(path, inner[-1], env, watch)

    # A view that is a function

    def _function(self, a: Address, path: str, function: t.Function) -> list[Door]:
        methods, rest = None, False
        for d in function.decorator_list:
            last = t.dotted(d).split(".")[-1]
            texts = [t.text_of(n).upper() for n in ast.walk(d) if t.text_of(n)]
            if last in ("require_http_methods", "api_view"):
                methods, rest = (
                    [m for m in texts if m not in ("HEAD", "OPTIONS")],
                    last == "api_view",
                )
            elif last in ("require_POST", "require_GET", "require_safe"):
                methods = ["POST"] if last == "require_POST" else ["GET"]
        if methods is None:
            methods = self._methods(path, function)
        found = []
        for method in methods or ["GET"]:
            env = Env(method)
            gates = [self.checks.decorator(path, d, env) for d in function.decorator_list]
            if rest:
                given = next(
                    (
                        d.args[0]
                        for d in function.decorator_list
                        if t.dotted(d).endswith("permission_classes") and d.args
                    ),
                    None,
                )
                gates = [
                    g
                    for d, g in zip(function.decorator_list, gates, strict=True)
                    if not t.dotted(d).endswith("permission_classes")
                ]
                gates.append(self._permissions(path, given, env))
            exempt = any(
                t.dotted(d).endswith("login_not_required") for d in function.decorator_list
            )
            gate = both(self._gates(a, Env(method, a.url, a.name), exempt), *gates)
            kinds = {p: "code" for p in t.view_arguments(function)[1:] if w.URL_CODE.search(p)}
            story = self.reader.read(path, function, kinds, env)
            page = method == "GET" and not rest
            name = a.url if page else f"{method} {a.url}"
            found.append(
                make_door(name, "page" if page else "address", gate, [story], path, function.lineno)
            )
        return share_personal(found)

    def _methods(self, path: str, function: t.Function) -> list[str]:
        """A page with a form has two doors: to see it, and to send it."""
        nodes = t.walk(function)
        compared = [
            t.text_of(n).upper()
            for c in nodes
            if isinstance(c, ast.Compare)
            if any(
                t.dotted(x).endswith("request.method")
                for x in ast.walk(c)
                if isinstance(x, ast.Attribute)
            )
            for n in ast.walk(c)
        ]
        used = {t.dotted(n) for n in nodes if isinstance(n, ast.Attribute)}
        asks_form = any(name.endswith(".is_valid") for name in used)
        if compared or asks_form:
            found = [m for m in dict.fromkeys(compared) if m in ("PUT", "PATCH", "DELETE", "POST")]
            return ["GET", *(found or ["POST"])]
        return ["POST"] if used & {"request.POST", "request.body", "request.FILES"} else ["GET"]

    # A view that is a class

    def _class(self, a: Address, path: str, node: ast.ClassDef) -> list[Door]:
        parents = self.app.parents(path, node)
        names = [n if isinstance(n, str) else n.name for _, n in parents]
        rest = any(isinstance(n, str) and _REST.search(n) for _, n in parents)
        found = []
        for method, does, action in self._class_methods(a, path, node, names):
            env = Env(method, "", "", action, node)
            env = replace(env, saves=does in _WRITES)
            own_rows = self._own_rows(path, node, env)
            env = replace(env, own_rows=own_rows)
            handler = self.app.method(path, node, action if a.detail else method.lower())
            exempt = any(
                t.dotted(d).endswith(("login_not_required",)) or "login_not_required" in t.names(d)
                for d in node.decorator_list
            )
            gates = [
                self._gates(a, Env(method, a.url, a.name), exempt),
                self._class_gate(path, node, parents, env),
            ]
            if handler:
                gates += [
                    self.checks.decorator(handler[0], d, env) for d in handler[1].decorator_list
                ]
            if rest:
                gates.append(self._rest_gate(path, node, handler, env))
            stories, more = self._class_stories(path, node, handler, does, env)
            page = method == "GET" and not rest
            name = a.url if page else f"{method} {a.url}"
            if a.detail and a.detail not in _ACTIONS:
                name = f"{method} {a.url}{a.detail}/"
            line = (
                handler[1].lineno
                if handler and a.detail and a.detail not in _ACTIONS
                else node.lineno
            )
            file = handler[0] if line != node.lineno else path
            found.append(
                make_door(
                    name, "page" if page else "address", both(*gates), stories, file, line, more
                )
            )
        return share_personal(found) or [self._unknown(a)]

    def _class_methods(
        self, a: Address, path: str, node: ast.ClassDef, names: list[str]
    ) -> list[tuple]:
        """(HTTP method, what the ready-made part does, action)"""
        if a.detail in _ACTIONS:
            method, _, does, _ = _ACTIONS[a.detail]
            return [(method, does, a.detail)]
        if a.detail:
            extra = self.app.method(path, node, a.detail)
            call = _extra(extra[1]) if extra else None
            given = t.keyword(call, "methods") if call else None
            texts = [t.text_of(n).upper() for n in ast.walk(given) if t.text_of(n)] if given else []
            return [(m, None, a.detail) for m in texts or ["GET"]]
        ready: dict[str, Does] = {}
        for name in names:
            for method, does in _VIEWS.get(name, {}).items():
                ready.setdefault(method, does)
            if name in _VIEWS:
                break
        own = [
            m
            for m in ("GET", "POST", "PUT", "PATCH", "DELETE")
            if self.app.method(path, node, m.lower())
        ]
        return [(m, ready.get(m), "") for m in dict.fromkeys([*ready, *own])]

    def _own_rows(self, path: str, node: ast.ClassDef, env: Env) -> bool:
        """get_queryset() returns self.request.user.orders.all(), or get_object() the visitor."""
        for name in ("get_object", "get_queryset"):
            if method := self.app.method(path, node, name):
                story = self.reader.read(*method, {}, env)
                if (
                    story.kind in ("mine", "visitor")
                    or either(g for _, g in story.returns).personal
                ):
                    return True
        return False

    def _class_stories(
        self, path: str, node: ast.ClassDef, handler: tuple | None, does: Does | None, env: Env
    ) -> tuple[list[Story], list[Act]]:
        steps = [*_STEPS_READ, *(_STEPS_WRITE if env.method not in _READ_METHODS else ())]
        methods = [self.app.method(path, node, name) for name in steps]
        helpers = [self.reader.read(*m, {}, env) for m in methods if m]
        main = [self.reader.read(*handler, {}, env)] if handler else []
        # The answer comes from the handler. The other steps only tell what it does.
        acts = [act for story in helpers for act in story.acts]
        gate = both(*(story.passes for story in helpers)) if helpers else OPEN
        acts = [replace(act, gate=both(gate, act.gate)) for act in acts]
        done = does in _WRITES and any(a.does is does for a in acts)
        if (
            does
            and does is not Does.SHOWS
            and not done
            and not (handler and self._replaces(handler[1]))
        ):
            new = env.action == "create" or (does is Does.CHANGES and self._only_adds(path, node))
            acts.append(Act(does, gate, env.own_rows and not new, new=new))
        return main or [Story(returns=[(None, gate)])], acts

    def _replaces(self, function: t.Function) -> bool:
        """An own post() that doesn't call the ready-made one"""
        return not any(
            isinstance(n, ast.Call) and t.dotted(n.func).startswith("super.")
            for n in t.walk(function)
        )

    def _only_adds(self, path: str, node: ast.ClassDef) -> bool:
        names = {n for _, n in self.app.parents(path, node) if isinstance(n, str)}
        return bool(names & {"CreateView", "CreateAPIView", "ListCreateAPIView"})

    def _class_gate(self, path: str, node: ast.ClassDef, parents: list, env: Env) -> Gate:
        """Decorators and mixins. A mixin only works if it stands before Django's view class."""
        gates = []
        tested = False
        for file, item in parents:
            if isinstance(item, ast.ClassDef):
                for d in item.decorator_list:
                    named = t.text_of(t.keyword(d, "name")) if isinstance(d, ast.Call) else ""
                    if named in ("", "dispatch", env.method.lower(), env.action):
                        gates.append(self.checks.decorator(file, d, env))
                for part in item.body:
                    if isinstance(part, t.Function) and part.name == "dispatch":
                        gates += [self.checks.decorator(file, d, env) for d in part.decorator_list]
                        story = self.reader.read(file, part, {}, env, watch="super.dispatch")
                        gates.append(either(story.reached) if story.reached else OPEN)
                    elif isinstance(part, t.Function) and part.name == "as_view":
                        gates.append(self._as_view(file, part, env))
            elif _LAST.search(item):
                break
            elif item in _LOGIN_ONLY:
                gates.append(LOGIN if item != "AccessMixin" else OPEN)
            elif item in _CERTAIN:
                gates.append(CERTAIN)
            elif item == "UserPassesTestMixin" and not tested:
                tested = True
                test = self.app.method(path, node, "test_func")
                gates.append(self._answer(test, env) if test else UNSURE)
            elif item.endswith("Mixin") and w.CHECK_NAME.search(item):
                gates.append(UNSURE)
        return both(*gates)

    def _answer(self, method: tuple[str, t.Function], env: Env) -> Gate:
        """What a test_func or has_permission proves if it says yes."""
        story = self.reader.read(*method, {}, env)
        always = all(isinstance(v, ast.Constant) and v.value for v, _ in story.returns)
        return UNSURE if story.truthy == OPEN and not always else story.truthy

    def _as_view(self, path: str, function: t.Function, env: Env) -> Gate:
        """as_view() that returns login_required(view)"""
        gates = [
            self.checks.decorator(path, n.value.func, env)
            for n in t.walk(function)
            if isinstance(n, ast.Return) and isinstance(n.value, ast.Call)
        ]
        return either(gates)

    # Django REST framework's permission classes

    def _rest_gate(self, path: str, node: ast.ClassDef, handler: tuple | None, env: Env) -> Gate:
        if handler and (extra := _extra(handler[1])):
            if given := t.keyword(extra, "permission_classes"):
                return self._permissions(handler[0], given, env)
        if method := self.app.method(path, node, "get_permissions"):
            return self._get_permissions(path, node, method, env)
        there = self.app.attribute(path, node, "permission_classes")
        return (
            self._permissions(there[0], there[1], env)
            if there
            else self._permissions(path, None, env)
        )

    def _get_permissions(self, path: str, node: ast.ClassDef, method: tuple, env: Env) -> Gate:
        """if self.action == "list": return [AllowAny()]"""
        file, function = method
        lists = self._reachable(file, function.body, env)
        gates = []
        for value in lists:
            if t.dotted(value).startswith("super."):
                there = self.app.attribute(path, node, "permission_classes")
                gates.append(self._permissions(*(there or (path, None)), env))
            else:
                gates.append(self._permissions(file, value, env))
        return either(gates) if gates else UNSURE

    def _reachable(self, path: str, body: list[ast.stmt], env: Env) -> list[ast.expr]:
        """The permission lists that this action can get."""
        reading = self.reader.reading(path, env)
        held: dict[str, ast.expr] = {}
        found: list[ast.expr] = []

        def follow(statements: list[ast.stmt]) -> bool:
            for s in statements:
                if isinstance(s, ast.If):
                    known = reading.decide(s.test)
                    ends = []
                    if known is not False:
                        ends.append(follow(s.body))
                    if known is not True:
                        ends.append(follow(s.orelse))
                    if all(ends):
                        return True
                elif isinstance(s, ast.Assign):
                    held[t.dotted(s.targets[0])] = s.value
                elif isinstance(s, ast.Return) and s.value:
                    value = s.value
                    if isinstance(value, ast.ListComp):  # [p() for p in permission_classes]
                        value = value.generators[0].iter
                    found.append(held.get(t.dotted(value), value))
                    return True
            return False

        follow(body)
        return found

    def _permissions(self, path: str, given: ast.expr | None, env: Env, depth: int = 0) -> Gate:
        if given is None:
            default = [
                (file, v)
                for file, value in self.settings.get("REST_FRAMEWORK", [])
                if isinstance(value, ast.Dict)
                for k, v in zip(value.keys, value.values, strict=True)
                if t.text_of(k) == "DEFAULT_PERMISSION_CLASSES"
            ]
            return self._permissions(*default[0], env, 1) if default and not depth else OPEN
        if isinstance(given, ast.List | ast.Tuple | ast.Set):
            return both(*(self._permission(path, p, env) for p in given.elts))
        if t.text_of(given):
            return self._permission(path, given, env)
        there = self.app.find(path, t.dotted(given)) if isinstance(given, ast.Name) else None
        return self._permissions(*there, env, depth + 1) if there and depth < 4 else UNSURE

    def _permission(self, path: str, node: ast.expr, env: Env) -> Gate:
        if isinstance(node, ast.BinOp):  # IsAdminUser | IsOwner
            sides = [
                self._permission(path, node.left, env),
                self._permission(path, node.right, env),
            ]
            return either(sides) if isinstance(node.op, ast.BitOr) else both(*sides)
        if isinstance(node, ast.UnaryOp):
            return UNSURE
        if text := t.text_of(node):  # "rest_framework.permissions.IsAuthenticated"
            module, _, last = text.rpartition(".")
            file = self.app.module_file(module)
            there = (file, self.app.values[file].get(last)) if file else None
        else:
            last = t.dotted(node).split(".")[-1]
            there = self.app.find(path, t.dotted(node))
        reads = env.method in ("GET", "HEAD", "OPTIONS")
        if there and isinstance(there[1], ast.ClassDef):
            return self._own_permission(*there, env)
        return _library_permission(last, reads)

    def _own_permission(self, path: str, node: ast.ClassDef, env: Env) -> Gate:
        gates = []
        env = replace(env, around=node)
        if method := self.app.method(path, node, "has_permission"):
            gates.append(self._answer(method, env))
        else:
            reads = env.method in ("GET", "HEAD", "OPTIONS")
            names = [n for _, n in self.app.parents(path, node) if isinstance(n, str)]
            gates += [_library_permission(n, reads) for n in names if n != "BasePermission"]
        about_row = self.app.method(path, node, "has_object_permission")
        if about_row and env.action not in ("list", "create"):
            # `obj` is a row, so `obj.owner == request.user` is a question about the owner.
            names = t.view_arguments(about_row[1])[2:]
            story = self.reader.read(*about_row, dict.fromkeys(names, "row"), env)
            gates.append(story.truthy)
        return both(*gates)


def _library_permission(name: str, reads: bool) -> Gate:
    if name in ("AllowAny", "BasePermission", ""):
        return OPEN
    if name.endswith("OrReadOnly") or name.endswith("OrAnonReadOnly"):
        return OPEN if reads else (LOGIN if name == "IsAuthenticatedOrReadOnly" else CERTAIN)
    if name in ("IsAuthenticated", "TokenHasScope"):
        return LOGIN if name == "IsAuthenticated" else UNSURE
    if name in ("DjangoModelPermissions", "DjangoObjectPermissions"):
        return LOGIN if reads else CERTAIN  # to read, it only asks for a login
    return CERTAIN if name in _CERTAIN else UNSURE


def _extra(function: t.Function) -> ast.Call | None:
    """@action(detail=True, methods=["post"])"""
    return next(
        (
            d
            for d in function.decorator_list
            if isinstance(d, ast.Call)
            and t.dotted(d).split(".")[-1] in ("action", "list_route", "detail_route")
        ),
        None,
    )


def _signs_in(a: Address) -> bool:
    """Django's own login page is open, also with LoginRequiredMiddleware."""
    return bool(
        re.search(
            r"(?i)^(login|password_?reset)|LoginView|PasswordReset",
            f"{a.detail or t.dotted(a.view) if a.view is not None else a.detail}",
        )
    )


def _clean(url: str) -> str:
    """r"^orders/(?P<id>[0-9]+)/$" -> orders/<id>/ and <int:id> -> <id>"""
    url = _GROUP.sub(r"<\1>", url[:300])
    url = re.sub(r"<\w{1,30}:(\w{1,60})>", r"<\1>", url)
    url = re.sub(r"\(\?:([^()]{0,200})\)\??", r"\1", url)
    return re.sub(r"\\([/.\-])", r"\1", url).strip("^").removesuffix("$").removesuffix("/?")
