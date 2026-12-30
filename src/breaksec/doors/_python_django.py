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
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, PERSONAL, UNSURE, Gate, both
from breaksec.doors._python_reader import Act, Env, Reader, Story, TooMuchCode

_MAX_ADDRESSES = 5_000  # urls.py files that include each other could give endless ones
# Ready-made classes tell in their name what they do: UpdateView, ListCreateAPIView
_READY = [
    ("List|Detail|Retrieve", "GET", Does.READS),
    ("Create|Update|Form|Delete|Template", "GET", Does.SHOWS),  # the page with the form
    ("Create|Update", "POST", Does.CHANGES),
    ("Delete|Destroy", "POST", Does.DELETES),
]
_REST = re.compile(r"APIView$|ViewSet$")
_CERTAIN = re.compile(
    r"^(IsAdminUser|HasAPIKey|(Permission|Staffuser|Staff|Superuser|Group)Required\w*)$"
)
_OPEN_PAGES = re.compile(r"^(Login|Logout|PasswordReset\w*|Token\w*)View$")
_GROUP = re.compile(r"\(\?P?<(\w{1,60})>(?:[^()]|\([^()]{0,200}\)){0,300}\)")


@dataclass(frozen=True)
class Address:
    url: str
    path: str  # of the urls.py file
    line: int
    view: ast.expr
    decorators: tuple[ast.expr, ...] = ()  # login_required(view) in urls.py


class Django:
    def __init__(self, reader: Reader, checks: Checks) -> None:
        self.reader, self.checks, self.app = reader, checks, reader.app
        self.seen: set[str] = set()  # urls.py files that we have read
        self.count = 0
        self.around: list[Gate] = []  # what the middleware proves
        for path in (p for p in self.app.trees if "settings" in p):
            for text in filter(None, map(t.text_of, t.everything(self.app.trees[path]))):
                module, _, name = text.rpartition(".")
                file = self.app.module_file(module) if name.endswith("Middleware") else None
                own = self.app.values[file].get(name) if file else None
                if name == "LoginRequiredMiddleware":
                    self.around.append(LOGIN)
                elif own and self.reader.refuses(file, ast.walk(own)):
                    self.around.append(UNSURE)  # it stops some visitors at some addresses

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
                doors.append(Door(a.url, "page", UNSURE.opens, Does.SHOWS, a.path, a.line))
        return doors

    def _module(self, path: str, node: ast.expr) -> str | None:
        """The file in include("shop.urls") or include(shop.urls)"""
        if isinstance(node, ast.Tuple) and node.elts:  # include(("shop.urls", "shop"))
            node = node.elts[0]
        if text := t.text_of(node):
            return self.app.module_file(text, path)
        file, rest = self.app.trace(path, t.dotted(node))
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
            yield Address(url, path, node.lineno, view, tuple(decorators))
        elif file := self._module(path, view.args[0]):
            yield from self._list(file, "urlpatterns", url, depth)
        elif t.text_of(view.args[0]) == "django.contrib.auth.urls":
            for name in ("Login", "Logout", "PasswordChange", "PasswordReset"):
                end = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()
                yield Address(f"{url}{end}/", path, node.lineno, ast.Name(f"{name}View"))
        else:
            found = list(self._patterns(path, view.args[0], url, depth + 1))
            name = t.text_of(view.args[0]) or t.dotted(view.args[0])
            if not found:
                name = re.sub(r"[^\w.]", "", name)[:60] or "another package"
                self.reader.notes.append(f"NOT CHECKED: the addresses that {name} adds")
            yield from found

    def _router(self, path: str, router: ast.expr, prefix: str) -> Iterator[Address]:
        """Django REST framework: router.register("boats", BoatViewSet)"""
        file, name = self.app.trace(path, t.dotted(router))
        for node in t.everything(self.app.trees[file]) if file else ():
            if isinstance(node, ast.Call) and t.dotted(node) == f"{name}.register" and node.args:
                url = f"{prefix}{_clean(self.app.text(file, node.args[0]) or '')}/"
                yield Address(url, file, node.lineno, node.args[-1])

    # Who can open them?

    def _doors(self, a: Address) -> list[Door]:
        name = t.dotted(a.view).removesuffix(".as_view")
        there = self.app.find(a.path, name)
        if there and isinstance(there[1], t.Function):
            return self._function(a, *there)
        if there and isinstance(there[1], ast.ClassDef):
            return self._class(a, *there)
        last = name.split(".")[-1]  # a view of a library
        does = max(_ready([last]).values(), default=None, key=list(Does).index)
        gate = both(*self._around(a, Env("GET"), a.view)) if does else UNSURE
        if name.endswith("site.urls"):  # Django's admin site only lets staff in
            gate, does = CERTAIN, Does.DELETES
        elif last.startswith("PasswordChange"):
            gate, does = PERSONAL, Does.CHANGES
        elif _OPEN_PAGES.match(last):
            gate = OPEN
        return [Door(a.url, "page", gate.opens, does or Does.SHOWS, a.path, a.line, gate.personal)]

    def _around(self, a: Address, env: Env, node: ast.AST) -> list[Gate]:
        """The middleware, and the decorators in urls.py"""
        marks = getattr(node, "decorator_list", [])
        exempt = any("login_not_required" in t.names(d) for d in marks)
        gates = [self.checks.decorator(a.path, d, env) for d in a.decorators]
        return gates if exempt else [*gates, *self.around]

    def _made(self, a: Address, env: Env, rest: bool, gates, stories, path, line, more=()) -> Door:
        gate = both(*gates)
        if gate == OPEN and w.URL_CODE.search(a.url):
            gate = UNSURE  # an invitation: only for people who have the link
        page = env.method == "GET" and not rest
        name, kind = (a.url, "page") if page else (f"{env.method} {a.url}", "address")
        return make_door(name, kind, gate, stories, path, line, more)

    def _function(self, a: Address, path: str, function: t.Function) -> list[Door]:
        """def boats(request)"""
        used = {t.dotted(n) for n in t.walk(function) if isinstance(n, ast.Attribute)}
        methods = [m for m in ("POST", "PUT", "PATCH", "DELETE")
                   if m in map(t.text_of, t.walk(function))]  # fmt: skip
        if "request.method" in used or any(name.endswith(".is_valid") for name in used):
            methods = [
                "GET",
                *(methods or ["POST"]),
            ]  # a page with a form: to see it, and to send it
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
            gates = [self.checks.decorator(path, d, env) for d in marks.values()]
            gates += self._around(a, env, function)
            if rest:
                given = marks.get("permission_classes")
                gates.append(
                    self._permissions(given.args[0] if isinstance(given, ast.Call) else None)
                )
            story = self.reader.read(path, function, {}, env)
            found.append(self._made(a, env, rest, gates, [story], path, function.lineno))
        return share_personal(found)

    def _class(self, a: Address, path: str, node: ast.ClassDef) -> list[Door]:
        """class Boats(LoginRequiredMixin, ListView)"""
        parents = self.app.parents(path, node)
        library = [n for _, n in parents if isinstance(n, str)]
        rest = any(map(_REST.search, library))
        ready = _ready(library)
        methods = [m for m in ("GET", "POST", "PUT", "PATCH", "DELETE")
                   if m in ready or self.app.member(path, node, m.lower())]  # fmt: skip
        if any(name.endswith("ViewSet") for name in library):
            self.reader.notes.append("NOT CHECKED: what the view sets of Django REST framework do")
            return [Door(a.url, "address", UNSURE.opens, Does.CHANGES, path, node.lineno)]
        found = []
        for method in methods:
            env = Env(method, node)
            handler = self.app.member(path, node, method.lower())
            marks = handler[1].decorator_list if handler else []
            gates = [self.checks.decorator(handler[0], d, env) for d in marks]
            gates += [*self._around(a, env, node), *self._class_gates(parents, env)]
            if rest:
                there = self.app.member(path, node, "permission_classes")
                changed = self.app.member(path, node, "get_permissions")
                gates.append(self._permissions(there[1] if there and not changed else None))
            stories, more = self._class_stories(path, node, handler, ready.get(method), env)
            found.append(self._made(a, env, rest, gates, stories, path, node.lineno, more))
        return share_personal(found)

    def _class_stories(
        self, path: str, node: ast.ClassDef, handler: tuple | None, does: Does | None, env: Env
    ) -> tuple[list[Story], list[Act]]:
        """The handler gives the answer. The other methods only tell what happens."""
        steps = ["get_object", "get_queryset", "get_context_data"]
        if env.method != "GET":
            steps += ["form_valid", "perform_create"]
        helpers = [m for s in steps if (m := self.app.member(path, node, s))]
        stories = [self.reader.read(*m, {}, env) for m in helpers]
        own = any(
            s.kind in ("mine", "visitor") for s in stories
        )  # it only finds the visitor's rows
        acts = [act for story in stories for act in story.acts]
        gate = both(*(story.passes for story in stories))
        replaced = handler and "super" not in t.names(handler[1])
        if does and does is not Does.SHOWS and not replaced:
            # form.instance.owner = self.request.user
            saves = [t.names(f) for _, f in helpers if f.name in ("form_valid", "perform_create")]
            acts.append(Act(does, gate, own or any("user" in names for names in saves)))
        kinds = {"self.get_object": "mine"} if own else {}
        main = self.reader.read(*handler, kinds, env) if handler else Story([(None, gate)])
        return [main], acts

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
                            yield UNSURE
            elif re.search(r"View$|ViewSet$", item):
                return
            elif item == "UserPassesTestMixin":
                test = self.app.member(*parents[0], "test_func")
                proof = self.reader.read(*test, {}, env).truthy if test else OPEN
                yield UNSURE if proof == OPEN else proof
            elif item.endswith("Mixin") and w.CHECK_NAME.search(item):
                yield LOGIN if item == "LoginRequiredMixin" else _permission(item)

    def _permissions(self, given: ast.expr | None) -> Gate:
        """[IsAuthenticated, IsOwner] of Django REST framework: all of them have to say yes. Without
        such a list, the settings decide."""
        return (
            both(*(_permission(w.last(p)) for p in getattr(given, "elts", []))) if given else UNSURE
        )


def _ready(names: list[str]) -> dict[str, Does]:
    """{method: what the ready-made class does}"""
    found: dict[str, Does] = {}
    for name in names:
        for words, method, does in _READY:
            if re.search(words, name) and name.endswith("View"):
                found.setdefault(method, does)
    return found


def _permission(name: str) -> Gate:
    """A permission class or a mixin"""
    if name in ("AllowAny", "IsAuthenticated"):
        return OPEN if name == "AllowAny" else LOGIN
    return CERTAIN if _CERTAIN.match(name) else UNSURE


def _clean(url: str) -> str:
    """r"^orders/(?P<id>[0-9]+)/$" -> orders/<id>/ and <int:id> -> <id>"""
    url = re.sub(r"<\w{1,30}:(\w{1,60})>", r"<\1>", _GROUP.sub(r"<\1>", url[:300]))
    return re.sub(r"\\([/.\-])", r"\1", url).strip("^").removesuffix("$").removesuffix("/?")
