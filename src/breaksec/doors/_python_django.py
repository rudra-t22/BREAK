"""Doors of Django: every address in urls.py, also of Django REST framework."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Door
from breaksec.doors._python_app import Assignment, targets
from breaksec.doors._python_checks import Checks, make_door, share_personal
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, UNSURE, Gate, both, either
from breaksec.doors._python_reader import Act, Env, Reader, Story, TooMuchCode

_MAX_ADDRESSES = 5_000  # urls.py files that include each other could give endless ones
_PATHS = ("path", "re_path", "url")
# Ready-made classes tell in their name what they do: UpdateView, ListCreateAPIView, ListModelMixin
_READY = [
    ("List|Detail|Retrieve|ReadOnly|^ModelView", "GET", Does.READS),
    ("Create|^ModelView", "POST", Does.CHANGES),
    ("Update|^ModelView", "PUT", Does.CHANGES),
    ("Destroy|Delete|^ModelView", "DELETE", Does.DELETES),
    ("Create|Update|Form|Delete|Template", "GET", Does.SHOWS),  # the page with the form
]
_ACTIONS = {  # of a view set: (method, is it about one row)
    "list": ("GET", False),
    "create": ("POST", False),
    "retrieve": ("GET", True),
    "update": ("PUT", True),
    "destroy": ("DELETE", True),
}
_REST = re.compile(r"APIView$|ViewSet$|ModelMixin$")
_CERTAIN = re.compile(
    r"^(IsAdminUser|HasAPIKey|(Multiple)?(Permissions?|Staffuser|Staff|Superuser|Group)RequiredMixin)$"
)
_OPEN_LIBRARY = re.compile(
    r"^(Login|Logout|PasswordReset\w*|Token\w*)View$|^(serve|obtain_auth_token)$"
)
_HARMLESS = ("django.conf.urls.i18n", "debug_toolbar.urls", "django_browser_reload.urls")
_GROUP = re.compile(r"\(\?P?<(\w{1,60})>(?:[^()]|\([^()]{0,200}\)){0,300}\)")


@dataclass(frozen=True)
class Address:
    url: str
    path: str  # of the urls.py file
    line: int
    view: ast.expr | None
    decorators: tuple[ast.expr, ...] = ()  # login_required(view) in urls.py
    action: str = ""  # of a view set


class Django:
    def __init__(self, reader: Reader, checks: Checks) -> None:
        self.reader, self.checks, self.app = reader, checks, reader.app
        self.notes: list[str] = []
        self.seen: set[str] = set()  # urls.py files that we have read
        self.count = 0
        settings = {p: tree for p, tree in self.app.trees.items() if "settings" in p}
        texts = {t.text_of(n) for tree in settings.values() for n in t.everything(tree)}
        self.login_everywhere = any(x.endswith(".LoginRequiredMiddleware") for x in texts)
        self.middleware = [found for x in texts if "iddleware" in x and (found := self._own(x))]
        self.permissions: tuple[str, ast.expr] | None = None  # of Django REST framework
        for path in settings:
            value = self.app.values[path].get("REST_FRAMEWORK")
            for key, given in zip(
                getattr(value, "keys", []), getattr(value, "values", []), strict=False
            ):
                if t.text_of(key) == "DEFAULT_PERMISSION_CLASSES":
                    self.permissions = path, given

    def _own(self, text: str) -> tuple[str, ast.AST] | None:
        """The app's own class or function in "shop.middleware.StaffOnly" """
        module, _, name = text.rpartition(".")
        file = self.app.module_file(module)
        node = self.app.values[file].get(name) if file else None
        return (file, node) if node else None

    # Which addresses are there?

    def doors(self) -> list[Door]:
        files = [p for p in self.app.trees if "urlpatterns" in self.app.values[p]]
        included = {
            self._module(path, node.args[0])
            for path, tree in self.app.trees.items()
            for node in t.everything(tree)
            if isinstance(node, ast.Call) and node.args and w.last(node) == "include"
        }
        found = []
        for file in sorted(files, key=lambda f: f in included):  # first the ones at the top
            if file not in self.seen:
                found += self._values(file, "urlpatterns", "", 0)
        doors = []
        for a in dict.fromkeys(found):
            self.reader.next_door()
            try:
                doors += self._doors(a)
            except (TooMuchCode, RecursionError):
                doors.append(self._door(a, UNSURE))
        return doors

    def _module(self, path: str, node: ast.expr) -> str | None:
        """The file in include("shop.urls") or include(shop.urls)"""
        if text := t.text_of(node):
            return self.app.module_file(text, path)
        file, rest = self.app.trace(path, t.dotted(node))
        return file if file and not rest else None

    def _values(self, path: str, name: str, prefix: str, depth: int) -> Iterator[Address]:
        """The addresses in a list such as urlpatterns, also those added with +="""
        self.seen.add(path)
        for node in t.everything(self.app.trees[path]):
            if isinstance(node, Assignment) and node.value and t.dotted(targets(node)[0]) == name:
                yield from self._patterns(path, node.value, prefix, depth + 1)

    def _patterns(self, path: str, node: ast.expr, prefix: str, depth: int) -> Iterator[Address]:
        self.count += 1
        if depth > 20 or self.count > _MAX_ADDRESSES:
            return
        parts = getattr(node, "elts", [])
        if isinstance(node, ast.BinOp):
            parts = [node.left, node.right]
        elif isinstance(node, ast.Call) and w.last(node) in (
            "i18n_patterns",
            "format_suffix_patterns",
        ):
            parts = node.args
        elif isinstance(node, ast.Starred):
            parts = [node.value]
        for part in parts:
            yield from self._patterns(path, part, prefix, depth + 1)
        if isinstance(node, ast.Attribute) and node.attr == "urls":
            yield from self._router(path, node.value, prefix)
        elif isinstance(node, ast.Name | ast.Attribute):
            file, name = self.app.trace(path, t.dotted(node))
            if file and (file, name) != (path, "urlpatterns"):
                yield from self._values(file, name, prefix, depth)
        elif isinstance(node, ast.Call) and w.last(node) in _PATHS and len(node.args) > 1:
            url = prefix + _clean(self.app.text(path, node.args[0]) or "")
            view = node.args[1]
            if isinstance(view, ast.Call) and w.last(view) == "include" and view.args:
                yield from self._include(path, view.args[0], url, depth, node.lineno)
            elif w.last(view) == "urls" and not t.dotted(view).endswith("site.urls"):
                yield from self._router(path, view.value, url)
            else:
                decorators = []
                while isinstance(view, ast.Call) and view.args and w.last(view) != "as_view":
                    decorators.append(view.func)
                    view = view.args[0]
                yield Address(url, path, node.lineno, view, tuple(decorators))

    def _include(
        self, path: str, node: ast.expr, url: str, depth: int, line: int
    ) -> Iterator[Address]:
        if isinstance(node, ast.Tuple) and node.elts:  # include((patterns, "shop"))
            node = node.elts[0]
        name = t.text_of(node) or t.dotted(node)
        if file := self._module(path, node):
            yield from self._values(file, "urlpatterns", url, depth)
        elif name == "django.contrib.auth.urls":
            for view in ("LoginView", "LogoutView", "PasswordChangeView", "PasswordResetView"):
                end = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", view.removesuffix("View")).lower()
                yield Address(f"{url}{end}/", path, line, ast.Name(view, ast.Load()))
        elif not t.text_of(node) and (
            name.endswith(".urls") or not isinstance(node, ast.Attribute)
        ):
            yield from self._patterns(path, node, url, depth + 1)
        elif name not in _HARMLESS:
            package = re.sub(r"[^\w.]", "", name)[:60] or "another package"
            self.notes.append(f"NOT CHECKED: the addresses that {package} adds")

    def _router(self, path: str, router: ast.expr, prefix: str) -> Iterator[Address]:
        """Django REST framework: router.register("boats", BoatViewSet)"""
        file, name = self.app.trace(path, t.dotted(router))
        for node in t.everything(self.app.trees[file]) if file else ():
            if not isinstance(node, ast.Call) or t.dotted(node) != f"{name}.register":
                continue
            if len(node.args) < 2:
                continue
            url = f"{prefix}{_clean(self.app.text(file, node.args[0]) or '')}/"
            there = self.app.find(file, t.dotted(node.args[1]))
            if not there or not isinstance(there[1], ast.ClassDef):
                yield Address(url, file, node.lineno, node.args[1])
                continue
            ready = self._ready([n for _, n in self.app.parents(*there) if isinstance(n, str)])
            for action, (method, one) in _ACTIONS.items():
                if method in ready or self.app.method(*there, action):
                    end = "<id>/" if one else ""
                    yield Address(url + end, file, node.lineno, node.args[1], (), action)
            for _, item in self.app.parents(*there):
                for part in getattr(item, "body", []):
                    if isinstance(part, t.Function) and (extra := _extra(part)):
                        one = getattr(t.keyword(extra, "detail"), "value", False)
                        end = f"{'<id>/' if one else ''}{part.name}/"
                        yield Address(url + end, file, node.lineno, node.args[1], (), part.name)

    # Who can open them?

    def _door(self, a: Address, gate: Gate, does: Does = Does.SHOWS) -> Door:
        """A door of a library"""
        url = "/" + a.url.lstrip("/")
        return Door(
            url, "page", gate.opens, does, a.path, a.line, "PasswordChange" in w.last(a.view)
        )

    def _doors(self, a: Address) -> list[Door]:
        a = replace(a, url="/" + a.url.lstrip("/"))
        name = t.dotted(a.view).removesuffix(".as_view") if a.view else ""
        there = self.app.find(a.path, name)
        if there and isinstance(there[1], t.Function):
            return self._function(a, *there)
        if there and isinstance(there[1], ast.ClassDef):
            return self._class(a, *there)
        last = name.split(".")[-1]
        around = self._around(a, Env("GET"))
        if name.endswith("site.urls"):  # Django's admin site only lets staff in
            return [self._door(a, CERTAIN, Does.DELETES)]
        if last.startswith("PasswordChange"):
            door = self._door(a, both(around, LOGIN), Does.CHANGES)
            return [replace(door, personal=True)]
        if _OPEN_LIBRARY.match(last):
            return [self._door(a, OPEN)]
        ready = self._ready([last]).values()
        return [
            self._door(
                a, around if ready else UNSURE, max(ready, default=Does.SHOWS, key=list(Does).index)
            )
        ]

    def _ready(self, names: list[str]) -> dict[str, Does]:
        """{method: what the ready-made part does}"""
        found: dict[str, Does] = {}
        for name in names:
            if re.search(r"(View|ViewSet|ModelMixin)$", name):
                for words, method, does in _READY:
                    if re.search(words, name):
                        # A browser can't send PUT or DELETE from a form.
                        method = method if method == "GET" or _REST.search(name) else "POST"
                        found.setdefault(method, does)
        return found

    def _around(self, a: Address, env: Env, node: ast.AST | None = None) -> Gate:
        """The middleware, and the decorators in urls.py"""
        gates = [self.checks.decorator(a.path, d, env) for d in a.decorators]
        marks = [t.names(d) for d in getattr(node, "decorator_list", [])]
        if not any("login_not_required" in names for names in marks):
            gates += [LOGIN] if self.login_everywhere else []
            for path, item in self.middleware:
                if self.reader.refuses(path, ast.walk(item)):
                    gates.append(UNSURE)  # it stops some visitors at some addresses
        return both(*gates)

    # A view that is a function

    def _function(self, a: Address, path: str, function: t.Function) -> list[Door]:
        methods, rest, permissions = self._methods(function), False, None
        decorators = []
        for d in function.decorator_list:
            last = w.last(d)
            if last in ("require_http_methods", "api_view"):
                texts = [t.text_of(n).upper() for n in ast.walk(d) if t.text_of(n)]
                methods, rest = [m for m in texts if m != "HEAD"] or ["GET"], last == "api_view"
            elif last in ("require_POST", "require_GET", "require_safe"):
                methods = ["POST"] if last == "require_POST" else ["GET"]
            elif last == "permission_classes" and isinstance(d, ast.Call) and d.args:
                permissions = path, d.args[0]
            else:
                decorators.append(d)
        found = []
        for method in methods:
            env = Env(method)
            gates = [self.checks.decorator(path, d, env) for d in decorators]
            gates += [self._permissions(permissions or self.permissions, env)] if rest else []
            story = self.reader.read(path, function, {}, env)
            gate = both(self._around(a, env, function), *gates)
            found.append(self._made(a, method, rest, gate, [story], path, function.lineno))
        return share_personal(found)

    def _made(self, a, method, rest, gate, stories, path, line, more=()) -> Door:
        page = method == "GET" and not rest
        if gate == OPEN and w.URL_CODE.search(a.url):
            gate = UNSURE  # an invitation: only for people who have the link
        name, kind = (a.url, "page") if page else (f"{method} {a.url}", "address")
        return make_door(name, kind, gate, stories, path, line, more)

    def _methods(self, function: t.Function) -> list[str]:
        """A page with a form has two doors: to see it, and to send it."""
        used = {t.dotted(n) for n in t.walk(function) if isinstance(n, ast.Attribute)}
        texts = {t.text_of(n) for n in t.walk(function)}
        sent = [m for m in ("POST", "PUT", "PATCH", "DELETE") if m in texts]
        if "request.method" in used or any(name.endswith(".is_valid") for name in used):
            return ["GET", *(sent or ["POST"])]
        return ["POST"] if used & {"request.POST", "request.body", "request.FILES"} else ["GET"]

    # A view that is a class

    def _class(self, a: Address, path: str, node: ast.ClassDef) -> list[Door]:
        parents = self.app.parents(path, node)
        library = [n for _, n in parents if isinstance(n, str)]
        rest = any(map(_REST.search, library))
        ready, extra = self._ready(library), None
        if a.action in _ACTIONS:
            methods = [_ACTIONS[a.action][0]]
        elif a.action:
            extra = _extra(self.app.method(path, node, a.action)[1])
            given = t.keyword(extra, "methods")
            methods = [t.text_of(n).upper() for n in getattr(given, "elts", [])] or ["GET"]
            ready = {}
        else:
            own = [m for m in ("GET", "POST", "PUT", "PATCH", "DELETE")
                   if self.app.method(path, node, m.lower())]  # fmt: skip
            methods = [*dict.fromkeys([*ready, *own])]
        found = []
        for method in methods:
            env = Env(method, action=a.action, around=node)
            handler = self.app.method(path, node, a.action or method.lower())
            gates = [self._around(a, env, node), *self._class_gates(parents, env)]
            if handler:
                gates += [
                    self.checks.decorator(handler[0], d, env) for d in handler[1].decorator_list
                ]
            if rest:
                gates.append(self._rest_gate(path, node, extra, env))
            stories, more = self._class_stories(path, node, handler, ready.get(method), env)
            line = handler[1].lineno if extra else node.lineno
            gate = both(*gates)
            found.append(self._made(a, method, rest, gate, stories, path, line, more))
        return share_personal(found) or [self._door(a, UNSURE)]

    def _class_stories(
        self, path: str, node: ast.ClassDef, handler: tuple | None, does: Does | None, env: Env
    ) -> tuple[list[Story], tuple[Act, ...]]:
        """The handler gives the answer. The other methods only tell what happens."""
        steps = ["get_object", "get_queryset", "get_context_data"]
        if env.method != "GET":
            steps += ["form_valid", "perform_create", "perform_update", "perform_destroy"]
        helpers = {s: m for s in steps if (m := self.app.method(path, node, s))}
        stories = {s: self.reader.read(*m, {}, env) for s, m in helpers.items()}
        rows = [stories[s] for s in steps[:2] if s in stories]
        own = any(s.kind in ("mine", "visitor") for s in rows)  # it only finds the visitor's rows
        kinds = dict.fromkeys(("self.object", "self.get_object"), "mine") if own else {}
        acts = [act for story in stories.values() for act in story.acts]
        gate = both(*(story.passes for story in stories.values()))
        replaced = handler and not any(t.dotted(n).startswith("super.") for n in t.walk(handler[1]))
        if does and does is not Does.SHOWS and not replaced:
            # form.instance.owner = self.request.user
            saves = [
                t.names(m[1]) for s, m in helpers.items() if s in ("form_valid", "perform_create")
            ]
            acts.append(Act(does, gate, own or any("user" in names for names in saves)))
        main = self.reader.read(*handler, kinds, env) if handler else Story([(None, gate)])
        return [main], tuple(acts)

    def _class_gates(self, parents: list, env: Env) -> Iterator[Gate]:
        """Decorators and mixins. A mixin only works if it stands before Django's view class."""
        for file, item in parents:
            if isinstance(item, ast.ClassDef):
                for d in item.decorator_list:
                    named = t.text_of(t.keyword(d, "name")) if isinstance(d, ast.Call) else ""
                    if named in ("", "dispatch", env.method.lower(), env.action):
                        yield self.checks.decorator(file, d, env)
                for part in item.body:
                    if isinstance(part, t.Function) and part.name == "dispatch":
                        yield from (
                            self.checks.decorator(file, d, env) for d in part.decorator_list
                        )
                        story = self.reader.read(file, part, {}, env, watch="super.dispatch")
                        yield either(story.reached)
                    elif isinstance(part, t.Function) and part.name == "as_view":
                        yield UNSURE  # it may wrap the view in login_required()
            elif re.search(r"View$|ViewSet$", item):
                return
            elif item == "UserPassesTestMixin":
                test = self.app.method(*parents[0], "test_func")
                yield self._answer(test, {}, env) if test else UNSURE
            elif item.endswith("Mixin") and w.CHECK_NAME.search(item):
                yield LOGIN if item == "LoginRequiredMixin" else _library(item, env)

    def _answer(self, method: tuple[str, t.Function], kinds: dict, env: Env) -> Gate:
        """What a test_func or has_permission proves if it says yes"""
        story = self.reader.read(*method, kinds, env)
        always = all(getattr(v, "value", None) is True for v, _ in story.returns)
        return UNSURE if story.truthy == OPEN and not always else story.truthy

    # Django REST framework's permission classes

    def _rest_gate(self, path: str, node: ast.ClassDef, extra: ast.Call | None, env: Env) -> Gate:
        given = t.keyword(extra, "permission_classes") if extra else None
        there = (path, given) if given else self.app.attribute(path, node, "permission_classes")
        usual = self._permissions(there or self.permissions, env)
        if given or not (method := self.app.method(path, node, "get_permissions")):
            return usual
        # if self.action == "list": return [AllowAny()]
        lists = [v for v, _ in self.reader.read(*method, {}, env).returns]
        return either(
            usual if t.dotted(v).startswith("super.") else self._permissions((method[0], v), env)
            for v in lists
        )

    def _permissions(self, given: tuple[str, ast.expr | None] | None, env: Env) -> Gate:
        """All classes in the list have to say yes."""
        if not given:
            return OPEN
        path, node = given
        if isinstance(node, ast.Name) and (there := self.app.find(path, node.id)):
            path, node = there
        parts = getattr(node, "elts", None)
        return UNSURE if parts is None else both(*(self._permission(path, p, env) for p in parts))

    def _permission(self, path: str, node: ast.expr, env: Env) -> Gate:
        if isinstance(node, ast.BinOp):  # IsAdminUser | IsOwner
            sides = [self._permission(path, side, env) for side in (node.left, node.right)]
            return either(sides) if isinstance(node.op, ast.BitOr) else both(*sides)
        text = t.text_of(node)  # "rest_framework.permissions.IsAuthenticated"
        there = self._own(text) if text else self.app.find(path, t.dotted(node))
        if not there or not isinstance(there[1], ast.ClassDef):
            return _library(text.rpartition(".")[2] or w.last(node), env)
        gates = [_library(n, env) for _, n in self.app.parents(*there) if isinstance(n, str)]
        env = replace(env, around=there[1])
        if method := self.app.method(*there, "has_permission"):
            gates = [self._answer(method, {}, env)]
        method = self.app.method(*there, "has_object_permission")
        if method and env.action not in ("list", "create"):
            # `obj` is a row, so `obj.owner == request.user` is a question about the owner.
            kinds = dict.fromkeys(t.view_arguments(method[1])[2:], "row")
            gates.append(self.reader.read(*method, kinds, env).truthy)
        return both(*gates)


def _library(name: str, env: Env) -> Gate:
    """A permission class or a mixin of a library"""
    if name in ("AllowAny", "BasePermission"):
        return OPEN
    if name.endswith("ReadOnly"):
        return OPEN if env.method == "GET" else LOGIN
    if name == "IsAuthenticated":
        return LOGIN
    return CERTAIN if _CERTAIN.match(name) else UNSURE


def _extra(function: t.Function) -> ast.Call | None:
    """@action(detail=True, methods=["post"])"""
    calls = [d for d in function.decorator_list if isinstance(d, ast.Call)]
    return next((d for d in calls if w.last(d) == "action"), None)


def _clean(url: str) -> str:
    """r"^orders/(?P<id>[0-9]+)/$" -> orders/<id>/ and <int:id> -> <id>"""
    url = re.sub(r"<\w{1,30}:(\w{1,60})>", r"<\1>", _GROUP.sub(r"<\1>", url[:300]))
    return re.sub(r"\\([/.\-])", r"\1", url).strip("^").removesuffix("$").removesuffix("/?")
