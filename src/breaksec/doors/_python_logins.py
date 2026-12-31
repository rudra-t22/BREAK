"""How do people get logged in, if a library asks code of the app who they are?

    class PassAuthentication(BaseAuthentication):
        def authenticate(self, request):
            if settings.POOL_DAY:
                return POOL_DIVER, None
            ...

`IsAuthenticated` and @login_required believe what such a function says. So if it also lets guests
in, then every login of the app has a second way in. The result is what a login proves here."""

from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Reason, Why
from breaksec.doors._python_app import PythonApp
from breaksec.doors._python_gate import (
    LOGIN,
    Gate,
    either,
    is_open,
    needs_account,
    unsure,
    with_way_in,
)
from breaksec.doors._python_reader import Answer, Env, Reader, Story

_ASKED = ("authenticate", "authenticate_credentials")  # what the framework calls
_MAX_LOGINS = 20


class Logins:
    def __init__(self, reader: Reader) -> None:
        self.reader, self.app = reader, reader.app
        self.known: dict[tuple, Gate] = {}  # many doors share one login
        self.everywhere: tuple[str, ast.expr] | None = None  # DEFAULT_AUTHENTICATION_CLASSES
        self.backends: list[tuple[str, ast.AST]] = []  # and middleware, from the settings
        for path in (p for p in self.app.trees if "settings" in p):
            self._settings(path)

    def _settings(self, path: str) -> None:
        rest: set[int] = set()
        for node in t.everything(self.app.trees[path]):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if t.text_of(key) == "DEFAULT_AUTHENTICATION_CLASSES":
                        self.everywhere = path, value
                        rest |= {id(n) for n in ast.walk(value)}
        for node in t.everything(self.app.trees[path]):
            if t.text_of(node) and id(node) not in rest and len(self.backends) < _MAX_LOGINS:
                if found := resolve(self.app, path, node):
                    self.backends.append(found)

    # Django

    def django(self, env: Env) -> Gate:
        """What request.user proves: the backends that check a password, and the middleware"""
        key = "django", env.method
        if key not in self.known:
            gates = [self._backend(path, node, env) for path, node in self.backends]
            self.known[key] = one_of([LOGIN, *gates])
        return self.known[key]

    def _backend(self, path: str, node: ast.AST, env: Env) -> Gate:
        if isinstance(node, ast.ClassDef):
            if found := self.app.method(path, node, "authenticate"):
                return self._asked(*found, node, env)
            methods = [self.app.method(path, node, x) for x in ("__call__", "process_request")]
            found = [m for m in methods if m]
        else:  # def pool_middleware(get_response): def middleware(request): ..
            found = [(path, n) for n in getattr(node, "body", ()) if isinstance(n, t.Function)]
            node = None
        gates = [LOGIN]
        for file, function in found:
            story = self.reader.read(file, function, env=Env(env.method, around=node, login=True))
            gates.append(judge(file, function, story, story.logs_in))
        return one_of(gates)

    def rest(
        self, path: str, listed: ast.expr | None, node: ast.AST, env: Env, own: bool = False
    ) -> Gate:
        """Django REST framework. `listed`: the authentication_classes of this view. `own`: the
        view chooses them with code."""
        if own:
            return unsure(Reason.LOGIN, path, node, "get_authenticators")
        if listed is None and self.everywhere:
            path, listed = self.everywhere
        if listed is None:
            return self.django(env)  # the framework then uses the login of Django
        key = id(listed), env.method
        if key not in self.known:
            parts = getattr(listed, "elts", None)
            if parts is None:
                gate = unsure(Reason.LOGIN, path, listed)
            else:
                gate = one_of(self._class(path, part, env) for part in parts[:_MAX_LOGINS])
            self.known[key] = gate
        return self.known[key]

    def _class(self, path: str, part: ast.expr, env: Env) -> Gate:
        found = resolve(self.app, path, part)
        if not found or not isinstance(found[1], ast.ClassDef):
            name = (t.text_of(part) or t.dotted(part)).split(".")[-1]
            return self.django(env) if name == "SessionAuthentication" else LOGIN
        for name in _ASKED:
            if method := self.app.method(*found, name):
                return self._asked(*method, found[1], env)
        library = [n for _, n in self.app.parents(*found) if isinstance(n, str)]
        return self.django(env) if "SessionAuthentication" in library else LOGIN

    def _asked(self, path: str, function: t.Function, node: ast.ClassDef, env: Env) -> Gate:
        """A function that the framework asks: who is this?"""
        # What the caller typed in: authenticate(self, request, username=None, password=None)
        given = [a.arg for a in (*function.args.args[1:], *function.args.kwonlyargs)]
        kinds = {name: "token" for name in given if w.TOKEN_WORD.search(name)}
        env = Env(env.method, around=node, login=True)
        story = self.reader.read(path, function, kinds, env)
        return judge(path, function, story, story.full)

    # Flask

    def flask(self, hooks: Iterable[tuple[str, t.Function, str]]) -> Gate:
        """@login_manager.request_loader, and code that logs somebody in before each page"""
        gates = [LOGIN]
        for path, tree in self.app.trees.items():
            for node in t.functions(tree):
                if any(w.last(d) == "request_loader" for d in node.decorator_list):
                    story = self.reader.read(path, node, env=Env(login=True))
                    gates.append(judge(path, node, story, story.full))
        for path, function, _ in hooks:
            story = self.reader.read(path, function, env=Env(login=True))
            gates.append(judge(path, function, story, story.logs_in))
        return one_of(gates)


def resolve(app: PythonApp, path: str, node: ast.AST) -> tuple[str, ast.AST] | None:
    """The class or function of this app that `PoolAuth` or the text "club.auth.PoolAuth" means"""
    node = node.func if isinstance(node, ast.Call) else node
    if text := t.text_of(node):
        module, _, last = text.rpartition(".")
        file = app.module_file(module, path) if module else None
        found = app.find(file, last) if file else None
    else:
        found = app.find(path, t.dotted(node))
    return found if found and isinstance(found[1], ast.ClassDef | t.Function) else None


def one_of(gates: Iterable[Gate]) -> Gate:
    """Each of these can log somebody in."""
    gates = list(gates)
    return either(gates) if gates else LOGIN


def knows(gate: Gate) -> bool:
    return needs_account(gate) or gate.otherwise is not None


def judge(path: str, function: t.Function, story: Story, answers: list[Answer]) -> Gate:
    """Who can be the visitor after this? Only its answers that are somebody count."""
    answers = [a for a in answers if not w.NOBODY.search(w.words(a.node))]
    # Whoever this function lets in is the visitor from here on: no later login stops them.
    known = [replace(a.gate, stops_later=False) for a in answers if knows(a.gate)]
    guests, unclear = [], []
    for a in (a for a in answers if not knows(a.gate)):
        made_up = is_open(a.gate) and (a.gate.setting or a.made_up or known)
        (guests if made_up else unclear).append(a)
    if unclear:
        reason = Reason.UNCHECKED if story.forged else Reason.LOGIN
        known.append(unsure(reason, path, function, function.name))
    gate = one_of(known)
    if not guests:
        return gate
    line = guests[0].node.lineno
    return with_way_in(gate, Why(Reason.WAY_IN, path, line, function.name, len(guests) - 1))
