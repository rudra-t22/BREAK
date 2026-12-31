"""Doors of Django: every address in urls.py, also of Django REST framework."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Door, Reason
from breaksec.doors._python_app import Assignment, targets
from breaksec.doors._python_checks import Checks, door_of, make_door, plain_name, share_personal
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, PERSONAL, Gate, both, unsure
from breaksec.doors._python_logins import Logins
from breaksec.doors._python_reader import Act, Env, Reader, Story, TooMuchCode
from breaksec.doors._python_rest import ACTIONS, Rest, Rule, action_mark, permission, ready_actions

_MAX_ADDRESSES = 5_000  # urls.py files that include each other could give endless ones
# Ready-made classes tell in their name what they do: UpdateView, ListCreateAPIView
_READY = [
    ("List|Detail|Retrieve", "GET", Does.READS),
    ("Create|Update|Form|Delete|Template", "GET", Does.SHOWS),  # the page with the form
    ("Create|Update", "POST", Does.CHANGES),
    ("Delete|Destroy", "POST", Does.DELETES),
]
_REST = re.compile(r"APIView$|ViewSet$")
_OPEN_PAGES = re.compile(r"^(Login|Logout|PasswordReset\w*)View$")
_GIVES_TOKEN = re.compile(r"^(Token\w*View|ObtainAuthToken|obtain_auth_token)$")
_GROUP = re.compile(r"\(\?P?<(\w{1,60})>(?:[^()]|\([^()]{0,200}\)){0,300}\)")


@dataclass(frozen=True)
class Address:
    url: str
    path: str  # of the urls.py file
    line: int
    view: ast.expr
    decorators: tuple[ast.expr, ...] = ()  # login_required(view) in urls.py
    # Only for a view set of Django REST framework:
    router: bool = False  # a router makes its addresses
    made: ast.Call | None = None  # Boats.as_view({"get": "list"})


class Django:
    def __init__(self, reader: Reader, checks: Checks) -> None:
        self.reader, self.checks, self.app = reader, checks, reader.app
        self.seen: set[str] = set()  # urls.py files that we have read
        self.count = 0
        self.rest = Rest(reader)
        self.logins = Logins(reader)
        reader.forget("user")
        self.around: list[Gate] = []  # what the middleware proves
        for path in (p for p in self.app.trees if "settings" in p):
            for text in filter(None, map(t.text_of, t.everything(self.app.trees[path]))):
                module, _, name = text.rpartition(".")
                file = self.app.module_file(module) if name.endswith("Middleware") else None
                own = self.app.values[file].get(name) if file else None
                if name == "LoginRequiredMiddleware":
                    self.around.append(LOGIN)
                elif own and self.reader.refuses(file, ast.walk(own)):
                    # It stops some visitors at some addresses.
                    self.around.append(unsure(Reason.CHECK, file, own, name))

    # Which addresses are there?

    def doors(self) -> list[Door]:
        calls = [(p, n) for p, tree in self.app.trees.items() for n in t.everything(tree)]
        calls = [(p, n) for p, n in calls if isinstance(n, ast.Call) and w.last(n) == "include"]
        included = {self._module(path, node.args[0]) for path, node in calls if node.args}
        files = [p for p in self.app.trees if "urlpatterns" in self.app.values[p]]
        found = []
        for file in sorted(files, key=lambda f: f in included):  # first the ones at the top
            if file not in self.seen:
                found += self._list(file, "urlpatterns", "", 0)
        doors = []
        for a in dict.fromkeys(found):
            self.reader.next_door()
            try:
                doors += self._doors(replace(a, url="/" + a.url.lstrip("/")))
            except (TooMuchCode, RecursionError):
                gate = unsure(Reason.TOO_MUCH, a.path, a.view)
                doors.append(door_of(gate, a.url, "page", Does.SHOWS, (a.path, a.line)))
        self.reader.login = LOGIN  # what follows is no Django
        return doors

    def _module(self, path: str, node: ast.expr) -> str | None:
        """The file in include("shop.urls") or include(shop.urls)"""
        if isinstance(node, ast.Tuple) and node.elts:  # include(("shop.urls", "shop"))
            node = node.elts[0]
        if text := t.text_of(node):
            return self.app.module_file(text, path)
        file, rest = self.app.trace(path, t.dotted(node) or "a list")
        return file if file and not rest else None

    def _list(self, path: str, name: str, prefix: str, depth: int) -> Iterator[Address]:
        """The addresses in a list such as urlpatterns, also those added with +="""
        self.seen.add(path)
        for node in t.everything(self.app.trees[path]):
            if isinstance(node, Assignment) and node.value and t.dotted(targets(node)[0]) == name:
                yield from self._patterns(path, node.value, prefix, depth + 1)

    def _patterns(self, path: str, node: ast.expr, prefix: str, depth: int) -> Iterator[Address]:
        self.count += 1
        if depth > 20 or self.count > _MAX_ADDRESSES:
            return
        name = t.dotted(node)
        file, rest = self.app.trace(path, name)
        if isinstance(node, ast.Call) and w.last(node) in ("path", "re_path", "url"):
            yield from self._path(path, node, prefix, depth)
        elif name.endswith(".urls"):
            yield from self._router(path, node.value, prefix)
        elif (
            isinstance(node, ast.Name | ast.Attribute)
            and file
            and (file, rest) != (path, "urlpatterns")
        ):
            yield from self._list(file, rest, prefix, depth)
        else:  # a list, a + b, or i18n_patterns(..)
            for part in ast.iter_child_nodes(node):
                if isinstance(part, ast.expr):
                    yield from self._patterns(path, part, prefix, depth + 1)

    def _path(self, path: str, node: ast.Call, prefix: str, depth: int) -> Iterator[Address]:
        """path("boats/", views.boats) or path("shop/", include("shop.urls"))"""
        if len(node.args) < 2:
            return
        url, view = prefix + _clean(self.app.text(path, node.args[0]) or ""), node.args[1]
        if not isinstance(view, ast.Call) or w.last(view) != "include" or not view.args:
            decorators = []
            while isinstance(view, ast.Call) and view.args and w.last(view) != "as_view":
                decorators.append(view.func)
                view = view.args[0]
            there = self.app.find(path, t.dotted(view)) if isinstance(view, ast.Name) else None
            if there and w.last(there[1]) == "as_view":  # boat_list = Boats.as_view({..})
                path, view = there
            made = view if isinstance(view, ast.Call) and view.args else None
            yield Address(url, path, node.lineno, view, tuple(decorators), made=made)
        elif file := self._module(path, view.args[0]):
            yield from self._list(file, "urlpatterns", url, depth)
        elif t.text_of(view.args[0]) == "django.contrib.auth.urls":
            for name in ("Login", "Logout", "PasswordChange", "PasswordReset"):
                end = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()
                yield Address(f"{url}{end}/", path, node.lineno, ast.Name(f"{name}View"))
        else:
            found = list(self._patterns(path, view.args[0], url, depth + 1))
            name = t.text_of(view.args[0]) or t.dotted(view.args[0])
            if not found and not name.startswith("django."):
                self.reader.notes.append(f"NOT CHECKED: the addresses that {plain_name(name)} adds")
            yield from found

    def _router(
        self, path: str, router: ast.expr, prefix: str, above: tuple = ()
    ) -> Iterator[Address]:
        """Django REST framework: router.register("boats", BoatViewSet)"""
        file, name = self.app.trace(path, t.dotted(router))
        if (file, name) in above or len(above) > 20:
            return
        empty = True
        for node in t.everything(self.app.trees[file]) if file else ():
            if not isinstance(node, ast.Call) or not node.args:
                continue
            other = t.dotted(node.args[0])
            if t.dotted(node) == f"{name}.registry.extend" and other.endswith(".registry"):
                empty = False
                yield from self._router(file, node.args[0].value, prefix, (*above, (file, name)))
            elif t.dotted(node) == f"{name}.register":
                empty = False
                text = self.app.text(file, node.args[0])
                url = f"{prefix}{'<unknown>' if text is None else _clean(text)}/"
                view = node.args[1] if len(node.args) > 1 else t.keyword(node, "viewset")
                yield Address(url, file, node.lineno, view or node, router=True)
        if empty:
            self.reader.notes.append(f"NOT CHECKED: the addresses that {plain_name(name)} adds")

    # Who can open them?

    def _doors(self, a: Address) -> list[Door]:
        name = t.dotted(a.view).removesuffix(".as_view")
        there = self.app.find(a.path, name)
        if there and isinstance(there[1], t.Function):
            return self._function(a, *there)
        if there and isinstance(there[1], ast.ClassDef):
            return self._class(a, *there)
        last = name.split(".")[-1]  # a view of a library
        self.reader.login = self.logins.django(Env("GET"))
        does = max(_ready([last]).values(), default=None, key=list(Does).index)
        if does:
            gate = both(*self._around(a, Env("GET"), a.view))
        else:
            gate = unsure(Reason.LIBRARY, a.path, a.view, last)
        if name.endswith("site.urls"):  # Django's admin site only lets staff in
            gate, does = self.reader.with_login(CERTAIN), Does.DELETES
        elif last.startswith("PasswordChange"):
            gate, does = self.reader.with_login(PERSONAL), Does.CHANGES
        elif _GIVES_TOKEN.match(last):
            return [Door(f"POST {a.url}", "address", OPEN.opens, Does.SHOWS, a.path, a.line)]
        elif _OPEN_PAGES.match(last):
            gate = OPEN
        does = does or Does.SHOWS
        return [door_of(gate, a.url, "page", does, (a.path, a.line), gate.personal)]

    def _around(self, a: Address, env: Env, node: ast.AST) -> list[Gate]:
        """The middleware, and the decorators in urls.py"""
        marks = getattr(node, "decorator_list", [])
        exempt = any("login_not_required" in t.names(d) for d in marks)
        gates = [self.checks.decorator(a.path, d, env) for d in a.decorators]
        return gates if exempt else [*gates, *map(self.reader.with_login, self.around)]

    def _function(self, a: Address, path: str, function: t.Function) -> list[Door]:
        """def boats(request)"""
        used = {t.dotted(n) for n in t.walk(function) if isinstance(n, ast.Attribute)}
        methods = [m for m in ("POST", "PUT", "PATCH", "DELETE")
                   if m in map(t.text_of, t.walk(function))]  # fmt: skip
        if "request.method" in used or any(name.endswith(".is_valid") for name in used):
            methods = ["GET", *(methods or ["POST"])]  # to see the form, and to send it
        else:
            methods = ["POST"] if used & {"request.POST", "request.body"} else ["GET"]
        marks = {w.last(d): d for d in function.decorator_list}
        rest = "api_view" in marks
        if listed := marks.get("require_http_methods") or marks.get("api_view"):
            methods = [x.upper() for x in map(t.text_of, ast.walk(listed)) if x] or ["GET"]
        elif "require_POST" in marks:
            methods = ["POST"]
        found = []
        for method in methods:
            env = Env(method)
            listed = _listed(function, "authentication_classes")
            self.reader.login = (
                self.logins.rest(path, listed, function, env) if rest else self.logins.django(env)
            )
            gates = [self.checks.decorator(path, d, env) for d in marks.values()]
            gates += self._around(a, env, function)
            if rest:
                asked = _listed(function, "permission_classes")
                rule = Rule(path, asked) if asked else self.rest.settings
                asks = "check_object_permissions" in t.names(function)
                gates.append(self.rest.gate(rule, env, asks, function, path))
            story = self.reader.read(path, function, {}, env)
            gate = both(*gates)
            found.append(make_door(env, a.url, not rest, gate, story, (path, function.lineno)))
        return share_personal(found)

    def _class(self, a: Address, path: str, node: ast.ClassDef) -> list[Door]:
        """class Boats(LoginRequiredMixin, ListView)"""
        parents = self.app.parents(path, node)
        library = [n for _, n in parents if isinstance(n, str)]
        if any(map(_REST.search, library)):
            return self._rest(a, path, node, parents)
        ready = _ready(library)
        methods = [m for m in ("GET", "POST", "PUT", "PATCH", "DELETE")
                   if m in ready or self.app.method(path, node, m.lower())]  # fmt: skip
        if not methods:
            gate = unsure(Reason.LIBRARY, path, node, node.name)
            return [door_of(gate, a.url, "address", Does.SHOWS, (path, node.lineno))]
        found = []
        for method in methods:
            env = Env(method, around=node)
            self.reader.login = self.logins.django(env)
            handler = self.app.method(path, node, method.lower())
            marks = handler[1].decorator_list if handler else []
            gates = [self.checks.decorator(handler[0], d, env) for d in marks]
            gates += [*self._around(a, env, node), *self._class_gates(parents, env)]
            own = self._own_rows(path, node)
            more = (Act(ready.get(method, Does.SHOWS), OPEN, own),)
            kinds = {"self.get_object": "mine"} if own else {}
            story = self.reader.read(*handler, kinds, env) if handler else Story()
            gate = both(*gates)
            found.append(make_door(env, a.url, True, gate, story, (path, node.lineno), more))
        return share_personal(found)

    def _own_rows(self, path: str, node: ast.ClassDef) -> bool:
        """self.request.user.orders.all(), or form.instance.owner = self.request.user"""
        steps = ("get_object", "get_queryset", "form_valid", "perform_create")
        helpers = [f for s in steps if (f := self.app.method(path, node, s))]
        return any("user" in t.names(f) for _, f in helpers)

    def _rest(self, a: Address, path: str, node: ast.ClassDef, parents: list) -> list[Door]:
        """A class of Django REST framework"""
        found = []
        own = self._own_rows(path, node)
        for end, method, action in self._rest_methods(a, path, node, parents):
            self.reader.next_door()
            env = Env(method, action=action, around=node)
            handler = self.app.method(path, node, action)
            self.reader.login = self._login(path, node, handler, env)
            marks = handler[1].decorator_list if handler else []
            gates = [self.checks.decorator(handler[0], d, env) for d in marks]
            gates += [*self._around(a, env, node), *self._class_gates(parents, env)]
            given = self._rule_of_action(a, handler, action)
            rule = self.rest.rule(path, node, env, given)
            one_row = self.rest.asks_about_row(path, node, action)
            gates.append(self.rest.gate(rule, env, one_row, node, path))
            kinds = {"self.get_object": "mine"} if own else {}
            story = self.reader.read(*handler, kinds, env) if handler else Story()
            does = ACTIONS[action][1] if action in ACTIONS else Does.SHOWS
            line = handler[1].lineno if handler and path == handler[0] else node.lineno
            place, more = (path, line), (Act(does, OPEN, own),)
            found.append(make_door(env, a.url + end, False, both(*gates), story, place, more))
        if found:
            return share_personal(found)
        gate = unsure(Reason.LIBRARY, path, node, node.name)
        return [door_of(gate, a.url, "address", Does.SHOWS, (path, node.lineno))]

    def _login(self, path: str, node: ast.ClassDef, handler: tuple | None, env: Env) -> Gate:
        """What a login proves here: @action(authentication_classes=[..]), or that of the class"""
        mark = action_mark(handler[1]) if handler else None
        listed = t.keyword(mark, "authentication_classes") if mark else None
        if listed is None and (found := self.app.member(path, node, "authentication_classes")):
            path, listed = found
        own = self.app.method(path, node, "get_authenticators")
        return self.logins.rest(path, listed, node, env, bool(own))

    def _rest_methods(
        self, a: Address, path: str, node: ast.ClassDef, parents: list
    ) -> list[tuple[str, str, str]]:
        """(end of the address, method, name of the method in the class)"""
        if a.router:
            found = list(self.rest.routes(path, node))
        elif a.made:
            pairs = getattr(a.made.args[0], "keys", []), getattr(a.made.args[0], "values", [])
            found = [("", t.text_of(k).upper(), t.text_of(v)) for k, v in zip(*pairs, strict=True)]
            if not all(method and action for _, method, action in found):
                return []
        else:
            library = [n for _, n in parents if isinstance(n, str)]
            found = [("", ACTIONS[x][0], x) for x in ready_actions(library)]
            own = [m for m in ("get", "post", "put", "patch", "delete")
                   if self.app.method(path, node, m)]  # fmt: skip
            found = [f for f in found if f[1].lower() not in own]
            found += [("", m.upper(), m) for m in own]
        allowed = self.app.member(path, node, "http_method_names")
        names = [t.text_of(n).upper() for n in getattr(allowed[1], "elts", [])] if allowed else []
        return [f for f in found if f[1] in names] if names and all(names) else found

    def _rule_of_action(self, a: Address, handler: tuple | None, action: str) -> ast.expr | None:
        """@action(permission_classes=[..]). A router uses it, and as_view() only if it is given:
        Boats.as_view({"get": "new"}, **Boats.new.kwargs)"""
        mark = action_mark(handler[1]) if handler else None
        own = t.keyword(mark, "permission_classes") if mark else None
        if not a.made:
            return own if a.router else None
        if given := t.keyword(a.made, "permission_classes"):
            return given
        others = [t.dotted(k.value) for k in a.made.keywords if k.arg is None]
        if not others:
            return None
        copied = all(name.endswith(f".{action}.kwargs") for name in others)
        return own if copied else others and a.made  # a call is no list, so that is "not sure"

    def _class_gates(self, parents: list, env: Env) -> Iterator[Gate]:
        """Decorators and mixins. A mixin only works if it stands before Django's view class."""
        for file, item in parents:
            if isinstance(item, ast.ClassDef):
                for d in item.decorator_list:
                    named = t.text_of(t.keyword(d, "name")) if isinstance(d, ast.Call) else ""
                    if named in ("", "dispatch", env.method.lower()):
                        yield self.checks.decorator(file, d, env)
                for part in item.body:
                    if getattr(part, "name", "") in ("dispatch", "as_view"):
                        yield from (
                            self.checks.decorator(file, d, env) for d in part.decorator_list
                        )
                        if self.reader.refuses(file, t.walk(part)) or part.name == "as_view":
                            yield unsure(Reason.CHECK, file, part, part.name)
            elif re.search(r"View$|ViewSet$", item):
                return
            elif item == "UserPassesTestMixin":
                test = self.app.method(*parents[0], "test_func")
                proof = self.reader.read(*test, {}, env).truthy if test else OPEN
                if proof == OPEN:
                    proof = unsure(Reason.CHECK, *(test or parents[0]), "test_func")
                yield proof
            elif item.endswith("Mixin") and w.CHECK_NAME.search(item):
                if self.app.missing(file, item):
                    yield unsure(Reason.MISSING, file, parents[0][1], item)
                    continue
                place = file, parents[0][1]
                gate = LOGIN if item == "LoginRequiredMixin" else permission(item, *place)
                yield self.reader.with_login(gate)


def _listed(function: t.Function, name: str) -> ast.expr | None:
    """[IsMember] in @permission_classes([IsMember]). It only works if it stands below @api_view."""
    below = False
    for d in function.decorator_list:
        if below and w.last(d) == name and isinstance(d, ast.Call) and d.args:
            return d.args[0]
        below = below or w.last(d) == "api_view"
    return None


def _ready(names: list[str]) -> dict[str, Does]:
    """{method: what the ready-made class does}"""
    found: dict[str, Does] = {}
    for name in names:
        for words, method, does in _READY:
            if re.search(words, name) and name.endswith("View"):
                found.setdefault(method, does)
    return found


def _clean(url: str) -> str:
    """r"^orders/(?P<id>[0-9]+)/$" -> orders/<id>/ and <int:id> -> <id>"""
    url = re.sub(r"<\w{1,30}:(\w{1,60})>", r"<\1>", _GROUP.sub(r"<\1>", url[:300]))
    return re.sub(r"\\([/.\-])", r"\1", url).strip("^").removesuffix("$").removesuffix("/?")
