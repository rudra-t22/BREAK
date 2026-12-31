"""What the whole app tells about one function.

A route is often one line of an answer: who may call it is written in deps.py, and the query is
in a service file. This finds those other pieces by their name.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from functools import lru_cache

from breaksec.checks.python import _token
from breaksec.checks.python import _tree as t

# Checks that only prove that somebody is logged in, not who they are.
_LOGIN = re.compile(
    r"(?i)^((fresh_)?login_required|jwt_required|auth_required|requires_auth|require_login"
    r"|((get|require)_)?(current_|authenticated_)?(active_)?user(_id)?"
    r"|(get_)?current_(account|member|customer|person|student|profile|identity))$"
)
_LOGIN_NAME = re.compile(r"(?i)log(ged)?_?in|auth|user|member|current|identity|account")
_ROLE_INSIDE = re.compile(r"(?i)admin|role|staff|superuser|perm|forbid|HTTP_403")
_ROLE_FIELD = re.compile(r"(?i)(^|_)(role|roles|user_type|position)$")
# People with these roles are ordinary visitors, so an address with this word is no staff area.
_ORDINARY = {"user", "member", "customer", "student", "patient", "client", "guest", "active"}
_ORDINARY |= {"owner", "author", "public", "published", "verified", "logged", "in", "authenticated"}
_TOKENS = re.compile(  # the calls that check a token; other checks don't say that it is signed
    r"(^|\.)(jwt\.decode|verify_id_token|verify_session_cookie|verify_oauth2_token"
    r"|verify_jwt_in_request|compare_digest|verify|(?<!un)\w*(verify|check|validate)\w*"
    r"(token|jwt|signature|key)\w*)$"
)
_DEPTH = 3  # how many checks that depend on other checks are followed


def _pieces(function: t.Function) -> tuple[ast.AST, ...]:
    """A decorator does its work in the function inside it, so that one is read too."""
    inside = [n for n in function.body if isinstance(n, t.Function)]
    return tuple(node for f in [function, *inside] for node in t.walk(f))


def _forbids(nodes: tuple[ast.AST, ...] | list[ast.AST]) -> bool:
    """Does this code refuse somebody with "403, not allowed"?"""
    return any(
        (isinstance(n, ast.Constant) and n.value == 403)
        or (isinstance(n, ast.Name | ast.Attribute) and "403" in t.dotted(n))
        or (isinstance(n, ast.Name) and n.id == "PermissionDenied")
        for n in nodes
    )


class App:
    def __init__(self, trees: tuple) -> None:
        self.functions: dict[str, list[tuple[str, t.Function]]] = {}  # name -> (file, function)
        self.aliases: dict[str, str] = {}  # Me = Annotated[User, Depends(x)]: "Me" -> "x"
        self.class_of: dict[int, ast.ClassDef] = {}  # the class around a method
        self._kinds: dict[str, str] = {}
        self._file_of: dict[int, ast.Module] = {}  # function -> the file it is written in
        self._forged: dict[int, bool] = {}
        for path, _, tree in trees:
            for node in t.everything(tree):
                if isinstance(node, t.Function):
                    self._file_of[id(node)] = tree
                    self.functions.setdefault(node.name, []).append((path, node))
                elif isinstance(node, ast.ClassDef):
                    methods = (n for n in node.body if isinstance(n, t.Function))
                    self.class_of.update((id(n), node) for n in methods)
                elif isinstance(node, ast.Assign) and t.dotted(node.value) == "Annotated":
                    for wanted in _depends(node.value):
                        self.aliases[t.dotted(node.targets[0])] = wanted

    def dependencies(self, function: t.Function, route_calls: list) -> Iterator[tuple[str, str]]:
        """(parameter, what it depends on) for Depends(x) and types such as CurrentUser."""
        for call in route_calls:
            for name in _depends(t.keyword(call, "dependencies")):
                yield "", name
        args = function.args
        defaults = [None] * (len(args.args) - len(args.defaults)) + list(args.defaults)
        pairs = [*zip(args.args, defaults, strict=True)]
        pairs += zip(args.kwonlyargs, args.kw_defaults, strict=True)
        for arg, default in pairs:
            for name in [*_depends(default), *_depends(arg.annotation)]:
                yield arg.arg, name
            if arg.annotation:
                kind = t.dotted(arg.annotation).split(".")[-1]
                if kind in self.aliases or kind == "CurrentUser":
                    yield arg.arg, self.aliases.get(kind, "current_user")

    def checks_role(self, function: t.Function, route_calls: list) -> bool:
        """Does a decorator or dependency ask for more than a login, such as @seller_required?"""
        for d in function.decorator_list:
            name = t.dotted(d).split(".")[-1]
            kind = self.check_kind(name)
            if kind == "role" or (not kind and name.endswith("_required")):
                return True
        return any(
            self.check_kind(n) == "role" for _, n in self.dependencies(function, route_calls)
        )

    def callers(self, function: t.Function) -> set[str]:
        """The parameters that hold the visitor: `me` in me=Depends(current_user)."""
        return {p for p, name in self.dependencies(function, []) if p and self.check_kind(name)}

    def check_kind(self, name: str, depth: int = 0) -> str:
        """What a decorator or dependency proves: "role", "login", or "" if we can't tell."""
        if name not in self._kinds:
            self._kinds[name] = ""  # for checks that depend on each other in a circle
            self._kinds[name] = self._find_kind(name, depth)
        return self._kinds[name]

    def forged(self, function: t.Function, route_calls: list | tuple = (), depth: int = 0) -> bool:
        """Does it take the visitor from a token whose signature nobody checks, itself or in a
        function that it calls or depends on?"""
        key = id(function)
        if key not in self._forged:
            self._forged[key] = False  # for functions that call each other in a circle
            self._forged[key] = self._reads_unchecked(function, route_calls, depth)
        return self._forged[key]

    def _reads_unchecked(self, function: t.Function, route_calls, depth: int) -> bool:
        tree = self._file_of[id(function)]
        calls = [n for n in _pieces(function) if isinstance(n, ast.Call)]
        if any(_token.checks(c, tree) and _TOKENS.search(t.dotted(c)) for c in calls):
            return False  # it may read the header first and then check the signature
        inside = [function, *(n for n in function.body if isinstance(n, t.Function))]
        if any(_token.unchecked_reads(f, tree) for f in inside):
            return not self._some_helper_checks(function, calls)
        if depth >= _DEPTH:
            return False
        called = self._called(calls)
        called += [name for _, name in self.dependencies(function, route_calls)]
        inner = [f for name in called for _, f in self.functions.get(name, [])[:1]]
        return any(self.forged(f, (), depth + 1) for f in inner)

    def _called(self, calls: list[ast.Call]) -> list[str]:
        """The names of the functions that this repo has once."""
        names = [t.dotted(c.func).split(".")[-1] for c in calls]
        return [name for name in names if len(self.functions.get(name, [])) == 1]

    def _some_helper_checks(self, function: t.Function, calls: list[ast.Call]) -> bool:
        for name in self._called(calls):
            path_function = self.functions[name][0][1]
            tree = self._file_of[id(path_function)]
            inner = [n for n in _pieces(path_function) if isinstance(n, ast.Call)]
            checked = any(_token.checks(c, tree) and _TOKENS.search(t.dotted(c)) for c in inner)
            if path_function is not function and checked:
                return True
        return False

    def _find_kind(self, name: str, depth: int) -> str:
        if any(self.forged(f) for _, f in self.functions.get(name, [])[:3]):
            return ""  # whatever its name says
        found = "login" if _LOGIN.match(name) else ""
        for _, function in self.functions.get(name, [])[:3]:
            nodes = _pieces(function)
            words = {t.dotted(n).split(".")[-1] for n in nodes if isinstance(n, ast.Attribute)}
            words |= {n.id for n in nodes if isinstance(n, ast.Name)} | set(map(t.text_of, nodes))
            if _forbids(nodes) or any(map(_ROLE_INSIDE.search, words)):
                return "role"
            if depth < _DEPTH:
                inner = {self.check_kind(n, depth + 1) for _, n in self.dependencies(function, [])}
                if "role" in inner:
                    return "role"
                found = found or ("login" if "login" in inner else "")
            refuses = any(isinstance(n, ast.Constant) and n.value == 401 for n in nodes)
            if refuses and _LOGIN_NAME.search(name):
                found = "login"
        return found

    def helpers(self, function: t.Function) -> Iterator[tuple[ast.Call, str, t.Function]]:
        """(call, file, function) for each call of a function that this repo has once."""
        for node in t.walk(function):
            if isinstance(node, ast.Call):
                there = self.functions.get(t.dotted(node.func).split(".")[-1], [])
                if len(there) == 1 and there[0][1] is not function:
                    yield node, *there[0]

    def role_words(self) -> set[str]:
        """This app's own words for people with more rights, from checks that answer 403:
        `if user.role != "coach": abort(403)` gives "coach", `is_desk_staff` "desk", "staff"."""
        words: set[str] = set()
        for functions in self.functions.values():
            for _, function in functions:
                for node in t.walk(function):
                    if isinstance(node, ast.If) and _forbids(
                        [n for s in node.body for n in t.walk(s)]
                    ):
                        words |= _role_words_in(node.test)
        return words - _ORDINARY


@lru_cache(maxsize=2)
def read_app(trees: tuple) -> App:
    """Several checks ask about the same app, so it is read once."""
    return App(trees)


def _depends(node: ast.AST | None) -> list[str]:
    """The names in Depends(name) and Security(name)."""
    return [
        t.dotted(n.args[0]).split(".")[-1]
        for n in (ast.walk(node) if node else ())
        if isinstance(n, ast.Call) and n.args and t.dotted(n).endswith(("Depends", "Security"))
    ]


def _role_words_in(test: ast.expr) -> set[str]:
    words: set[str] = set()
    for node in ast.walk(test):
        if isinstance(node, ast.Compare) and any(
            _ROLE_FIELD.search(t.last_name(n)) for n in [node.left, *node.comparators]
        ):
            words |= {t.text_of(n).lower() for n in ast.walk(node)} - {"", "role"}
        name = t.last_name(node) if isinstance(node, ast.expr) else ""
        if name.startswith("is_"):
            words |= set(name.lower().split("_")[1:])
    return words


def arguments(call: ast.Call, function: t.Function) -> list[tuple[str, ast.expr]]:
    """(parameter, value) for each value that this call gives to the function."""
    found = list(zip(t.view_arguments(function), call.args, strict=False))
    return found + [(k.arg, k.value) for k in call.keywords if k.arg]


def parameters_given(call: ast.Call, function: t.Function, given: set[str]) -> set[str]:
    """In which parameters of `function` do these variables of the caller arrive?"""
    return {
        name
        for name, value in arguments(call, function)
        if any(isinstance(n, ast.Name) and n.id in given for n in ast.walk(value))
    }
