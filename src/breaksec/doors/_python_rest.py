"""Django REST framework: which addresses does a view set have, and who may use them?

The rule for a door can stand in five places. The first one that is there counts:
  1. at one action:    @action(permission_classes=[..])
  2. a method:         def get_permissions(self)
  3. the class:        permission_classes = [..]
  4. the settings:     REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": [..]}
  5. nowhere:          then the framework lets everyone in
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from typing import NamedTuple

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Reason
from breaksec.doors._python_app import Assignment, targets
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, Gate, because, both, either, unsure
from breaksec.doors._python_reader import Env, Reader, Reading
from breaksec.doors._python_ties import NOTHING

# What the ready-made classes can do
ACTIONS = {
    "list": ("GET", Does.READS),
    "retrieve": ("GET", Does.READS),
    "create": ("POST", Does.CHANGES),
    "update": ("PUT", Does.CHANGES),
    "partial_update": ("PATCH", Does.CHANGES),
    "destroy": ("DELETE", Does.DELETES),
}
ONE_ROW = {"retrieve", "update", "partial_update", "destroy"}  # their address ends with an id
_READY = [
    (r"^ModelViewSet$", list(ACTIONS)),
    (r"^ReadOnlyModelViewSet$", ["list", "retrieve"]),
    (r"List\w*(APIView|Mixin)$", ["list"]),
    (r"Retrieve\w*(APIView|Mixin)$", ["retrieve"]),
    (r"Create\w*(APIView|Mixin)$", ["create"]),
    (r"Update\w*(APIView|Mixin)$", ["update", "partial_update"]),
    (r"Destroy\w*(APIView|Mixin)$", ["destroy"]),
]
_CERTAIN = re.compile(
    r"^(IsAdminUser|HasAPIKey|(Permission|Staffuser|Staff|Superuser|Group)Required\w*)$"
)
_LOOKING = ("GET", "HEAD", "OPTIONS")
_FROM_SETTINGS = "REST_FRAMEWORK"


class Unclear(Exception):
    pass


class Rule(NamedTuple):
    """The permission classes for a door, and the file where they are written"""

    path: str
    listed: ast.expr | None  # None: we can't read them
    reason: Reason = Reason.CHECK


def ready_actions(library: list[str]) -> list[str]:
    """What a class can do, from the names of the library classes that it is made from"""
    found = [
        a for name in library for words, able in _READY if re.search(words, name) for a in able
    ]
    return list(dict.fromkeys(found))


def permission(name: str, path: str, node: ast.AST, method: str = "") -> Gate:
    """A permission class or a mixin that comes from a library"""
    if name.endswith("ReadOnly") and method in _LOOKING:
        return OPEN  # IsAuthenticatedOrReadOnly, DjangoModelPermissionsOrAnonReadOnly
    if name in ("AllowAny", "IsAuthenticated"):
        return OPEN if name == "AllowAny" else LOGIN
    if name == "IsAuthenticatedOrReadOnly" and method:
        return LOGIN
    if name.startswith("DjangoModelPermissions") and method not in ("", *_LOOKING):
        return CERTAIN  # it asks for the right to change this kind of row
    return CERTAIN if _CERTAIN.match(name) else unsure(Reason.CHECK, path, node, name)


class Rest:
    def __init__(self, reader: Reader) -> None:
        self.reader, self.app = reader, reader.app
        self.settings = self._settings()

    def _settings(self) -> Rule:
        """What the settings ask for everywhere. [] if they say nothing about it."""
        unknown = Rule("", None, Reason.SETTINGS)
        found = []
        for path, tree in self.app.trees.items():
            for node in t.everything(tree):
                if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load):
                    if t.dotted(node.value).split(".")[-1] == _FROM_SETTINGS:
                        return unknown  # REST_FRAMEWORK["..."] = [..]
            given = self.app.values[path].get(_FROM_SETTINGS)
            if given is None:
                continue
            if not isinstance(given, ast.Dict) or None in given.keys:
                return unknown  # not written here, or with {**COMMON}
            if self.app.grows(path, _FROM_SETTINGS):
                return unknown
            pairs = zip(map(t.text_of, given.keys), given.values, strict=True)
            listed = dict(pairs).get("DEFAULT_PERMISSION_CLASSES", ast.List([]))
            found.append(Rule(path, listed))
        if len({ast.dump(rule.listed) for rule in found}) != 1:
            return unknown  # none, or two files that differ
        return found[0]

    # Which rule counts?

    def rule(self, path: str, node: ast.ClassDef, env: Env, own: ast.expr | None) -> Rule:
        """`own`: the permission_classes of one action"""
        if own is not None:
            return Rule(path, own)
        if method := self.app.method(path, node, "get_permissions"):
            try:
                return self._chosen(*method, path, node, env)
            except Unclear:
                return Rule(method[0], None)
        return self._of_class(path, node)

    def _of_class(self, path: str, node: ast.ClassDef) -> Rule:
        found = self.app.member(path, node, "permission_classes")
        return Rule(*found) if found else self.settings

    def _chosen(
        self, file: str, method: t.Function, path: str, node: ast.ClassDef, env: Env
    ) -> Rule:
        """def get_permissions(self): if self.action == "list": return [AllowAny()] .."""
        reading = Reading(self.reader, file, {}, env)
        given: dict[str, ast.expr] = {}  # rules = [..]
        value = _returned(method.body, reading, given)
        while isinstance(value, ast.IfExp):
            value = value.body if _sure(reading, value.test) else value.orelse
        if isinstance(value, ast.ListComp) and len(value.generators) == 1:
            loop = value.generators[0]  # [rule() for rule in rules]
            if loop.ifs or t.dotted(value.elt) != t.dotted(loop.target):
                raise Unclear
            name = t.dotted(loop.iter)
            value = given.get(name, loop.iter)
            if name == "self.permission_classes" and name not in given:
                return self._of_class(path, node)
        elif isinstance(value, ast.Name):
            value = given.get(value.id)
        elif t.dotted(value) == "super.get_permissions":
            if "self.permission_classes" not in given:
                return self._of_class(path, node)
            value = given["self.permission_classes"]
        if not isinstance(value, ast.List | ast.Tuple):
            raise Unclear
        return Rule(file, value)

    # What does it prove?

    def gate(self, rule: Rule, env: Env, one_row: bool | None, view: ast.AST, path: str) -> Gate:
        """All classes in the list have to say yes. `one_row`: does the framework also ask them
        about the row that is opened? None if we can't tell."""
        if rule.listed is None:
            name = "" if rule.reason is Reason.SETTINGS else "get_permissions"
            return unsure(rule.reason, path, view, name)
        if not isinstance(rule.listed, ast.List | ast.Tuple):
            return unsure(Reason.CHECK, rule.path, rule.listed)
        return both(*(self._class(rule.path, p, env, one_row) for p in rule.listed.elts))

    def _class(
        self, path: str, node: ast.expr, env: Env, one_row: bool | None, depth: int = 0
    ) -> Gate:
        self.reader.step()
        if (
            depth < 9
            and isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.BitOr | ast.BitAnd)
        ):
            sides = [self._class(path, n, env, one_row, depth + 1) for n in (node.left, node.right)]
            return either(sides) if isinstance(node.op, ast.BitOr) else both(*sides)
        if isinstance(node, ast.Call) and not node.args and not node.keywords:
            node = node.func  # get_permissions() gives [IsAdmin()]
        name = t.text_of(node) or t.dotted(node)
        if not name or not isinstance(node, ast.Name | ast.Attribute | ast.Constant):
            return unsure(Reason.CHECK, path, node)  # ~IsMember, or something that makes a class
        if t.text_of(node):  # "shop.permissions.IsMember" in the settings
            module, _, last = name.rpartition(".")
            file = self.app.module_file(module, path)
            found = (file, self.app.values[file].get(last)) if file else None
            missing = bool(file) and found[1] is None
        else:
            found, missing = self.app.find(path, name), self.app.missing(path, name)
        last = name.split(".")[-1]
        if missing:
            return unsure(Reason.MISSING, path, node, last)
        if not found:
            gate = permission(last, path, node, env.method)
            return gate if last == "HasAPIKey" else self.reader.with_login(gate)
        if not isinstance(found[1], ast.ClassDef):
            return unsure(Reason.CHECK, path, node, last)
        return self._own_class(*found, env, one_row)

    def _own_class(self, path: str, node: ast.ClassDef, env: Env, one_row: bool | None) -> Gate:
        """class IsMember(BasePermission): def has_permission(self, request, view): .."""
        gates = []
        if method := self.app.method(path, node, "has_permission"):
            gates.append(self._says_yes(*method, node, env))
        else:
            library = [n for _, n in self.app.parents(path, node) if isinstance(n, str)]
            library = [n for n in library if n not in ("BasePermission", "object")]
            gates += [
                self.reader.with_login(permission(name, path, node, env.method)) for name in library
            ]
        if method := self.app.method(path, node, "has_object_permission"):
            for arg in method[1].args.args[3:]:  # the row itself, whichever that is
                self.reader.given_by[id(method[1]), arg.arg] = NOTHING
            if one_row:
                gates.append(self._says_yes(*method, node, env))
            elif one_row is None:
                gates.append(unsure(Reason.CHECK, *method, node.name))
        return both(*gates)

    def _says_yes(self, path: str, method: t.Function, node: ast.ClassDef, env: Env) -> Gate:
        story = self.reader.read(path, method, {}, Env(env.method, around=node, action=env.action))
        if story.truthy.opens is OPEN.opens and not story.always:
            return unsure(Reason.CHECK, path, method, node.name)  # it asks something else
        return because(story.truthy, Reason.CHECK, path, method.lineno, node.name)

    def asks_about_row(self, path: str, node: ast.ClassDef, action: str) -> bool | None:
        """get_object() of the framework asks the permission classes about the row, too."""
        own = self.app.method(path, node, action)
        if not own and action not in ONE_ROW:
            return False  # a list, or a new row
        helper = self.app.method(path, node, "get_object")
        seen = t.names(own[1]) if own else {"get_object"}
        if helper and "get_object" in seen:
            seen = seen - {"get_object"} | t.names(helper[1])
        return True if seen & {"get_object", "check_object_permissions"} else None

    # The addresses of a view set

    def routes(self, path: str, node: ast.ClassDef) -> Iterator[tuple[str, str, str]]:
        """(end of the address, method, action), as a router makes them"""
        library = [n for _, n in self.app.parents(path, node) if isinstance(n, str)]
        key = "pk"
        for name in ("lookup_field", "lookup_url_kwarg"):
            there = self.app.member(path, node, name)
            key = t.text_of(there[1]) or key if there else key
        ready = ready_actions(library)
        for action, (method, _) in ACTIONS.items():
            if action in ready or self.app.method(path, node, action):
                yield (f"<{key}>/" if action in ONE_ROW else ""), method, action
        for file, item in self.app.parents(path, node):
            for part in getattr(item, "body", ()):
                marks = getattr(part, "decorator_list", [])
                if any(".mapping." in t.dotted(d) for d in marks):  # @new.mapping.delete
                    self.reader.notes.append("NOT CHECKED: second methods of a view set's actions")
                mark = action_mark(part) if isinstance(part, t.Function) else None
                if mark:
                    detail = t.keyword(mark, "detail")
                    one = not isinstance(detail, ast.Constant) or bool(detail.value)
                    end = self.app.text(file, t.keyword(mark, "url_path")) or part.name
                    given = t.keyword(mark, "methods")
                    methods = [t.text_of(n).upper() for n in ast.walk(given)] if given else ["GET"]
                    for method in filter(None, methods):
                        yield (f"<{key}>/" if one else "") + f"{end}/", method, part.name


def action_mark(function: t.Function) -> ast.Call | None:
    """@action(detail=True, permission_classes=[..])"""
    marks = [d for d in function.decorator_list if isinstance(d, ast.Call)]
    return next((d for d in marks if w.last(d) == "action"), None)


def _sure(reading: Reading, test: ast.expr) -> bool:
    answer = reading.decide(test)
    if answer is None:
        raise Unclear
    return answer


def _returned(body: list[ast.stmt], reading: Reading, given: dict) -> ast.expr | None:
    """The value that a simple function returns, if every `if` can be decided for this door.
    None if it comes to the end of `body`."""
    for node in body:
        reading.reader.step()
        if isinstance(node, ast.If):
            part = node.body if _sure(reading, node.test) else node.orelse
            if (found := _returned(part, reading, given)) is not None:
                return found
        elif isinstance(node, ast.Return):
            if node.value is None:
                raise Unclear
            return node.value
        elif isinstance(node, Assignment) and node.value and not isinstance(node, ast.AugAssign):
            given.update((t.dotted(target), node.value) for target in targets(node))
        elif not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
            raise Unclear  # only a comment in quotes does nothing
    return None
