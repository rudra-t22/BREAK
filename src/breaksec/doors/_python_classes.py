"""Of which class is this thing? `logs.remove(5)` runs LogService.remove, if `logs` is made by
`LogService(db)`, asked for with `logs: LogService`, or comes from a function that makes one."""

from __future__ import annotations

import ast

from breaksec.checks.python import _tree as t
from breaksec.doors._python_app import PythonApp, targets

Class = tuple[str, ast.ClassDef]  # the file, and the class in it
_DEPTH = 5  # self.a.b.c, or a function that calls a function


class Classes:
    def __init__(self, app: PythonApp) -> None:
        self.app = app
        self._attributes: dict[tuple[int, str], Class | None] = {}
        self._real: dict[tuple[int, str], tuple[str, t.Function] | None] = {}
        self._made_from: dict[int, list[Class]] | None = None  # class -> those that extend it

    def of(
        self, path: str, node: ast.AST | None, around: Class | None, local: dict, depth: int = 0
    ) -> Class | None:
        """`around`: the class of `self`. `local`: variable -> its value, or an ast.arg."""
        if node is None or depth > _DEPTH:
            return None
        if isinstance(node, ast.Await):
            return self.of(path, node.value, around, local, depth + 1)
        if isinstance(node, ast.Call):
            return self._made_by(path, node, around, local, depth)
        if isinstance(node, ast.Attribute):
            if holder := self.of(path, node.value, around, local, depth + 1):
                return self.attribute(*holder, node.attr, depth + 1)
            if t.dotted(node).endswith(f"app.state.{node.attr}") and node.attr in self.app.kept:
                return self.of(*self.app.kept[node.attr], None, {}, depth + 1)
            return self._in_module(path, t.dotted(node), depth)
        if not isinstance(node, ast.Name):
            return None
        if node.id == "self":
            return around
        if node.id in local:
            value = local[node.id]
            if isinstance(value, ast.arg):
                return self.annotated(path, value.annotation, depth + 1)
            return None if value is node else self.of(path, value, around, local, depth + 1)
        return self._in_module(path, node.id, depth)

    def _in_module(self, path: str, name: str, depth: int) -> Class | None:
        """passes = Passes() or passes: Passes = .., in this file or where it is imported from"""
        file, rest = self.app.trace(path, name)
        value = self.app.values.get(file, {}).get(rest)
        if value is None or isinstance(value, ast.ClassDef | t.Function):
            return None
        written = self.app.annotations.get((file, rest))
        found = self.annotated(file, written, depth + 1)
        return found or self.of(file, value, None, {}, depth + 1)

    def _made_by(
        self, path: str, call: ast.Call, around: Class | None, local: dict, depth: int
    ) -> Class | None:
        """Passes(key), get_passes() or factory.passes()"""
        found = None
        if isinstance(call.func, ast.Name) and call.func.id not in local:
            found = self.app.find(path, call.func.id)
        elif isinstance(call.func, ast.Attribute):
            found = self.app.find(path, t.dotted(call.func)) if _plain(call.func) else None
            if not found and (holder := self.of(path, call.func.value, around, local, depth + 1)):
                found = self.app.method(*holder, call.func.attr)
        if found and isinstance(found[1], ast.ClassDef):
            return found
        return self.result(*found, depth) if found and isinstance(found[1], t.Function) else None

    def result(self, path: str, function: t.Function, depth: int = 0) -> Class | None:
        """What a function gives back: `-> Passes`, or `return Passes()`"""
        if found := self.annotated(path, function.returns, depth + 1):
            return found
        ends = [n.value for n in t.walk(function) if isinstance(n, ast.Return | ast.Yield)]
        ends = [e for e in ends if e]
        local = {name: value for names, value in t.assignments(function) for name in names}
        return self.of(path, ends[0], None, local, depth + 1) if len(ends) == 1 else None

    def annotated(self, path: str, node: ast.expr | None, depth: int = 0) -> Class | None:
        """Passes, "Passes", Passes | None, Annotated[Passes, Depends(get_passes)]"""
        if node is None or depth > _DEPTH:
            return None
        if t.text_of(node).isidentifier():
            node = ast.Name(node.value, ast.Load())
        if isinstance(node, ast.BinOp):
            left = self.annotated(path, node.left, depth + 1)
            return left or self.annotated(path, node.right, depth + 1)
        if isinstance(node, ast.Subscript):
            if t.dotted(node).split(".")[-1] not in ("Annotated", "Optional"):
                return None  # list[Passes]
            parts = getattr(node.slice, "elts", [node.slice])
            if found := self.annotated(path, parts[0], depth + 1):
                return found
            wanted = [d.args[0] for d in parts[1:] if isinstance(d, ast.Call) and d.args]
            made = self.app.find(path, t.dotted(wanted[0])) if wanted else None
            function = made and isinstance(made[1], t.Function)
            return self.result(*made, depth + 1) if function else None
        if not isinstance(node, ast.Name | ast.Attribute):
            return None
        found = self.app.find(path, t.dotted(node))
        if found and isinstance(found[1], ast.ClassDef):
            return found
        return self.annotated(*found, depth + 1) if found and found[1] is not node else None

    def attribute(self, path: str, node: ast.ClassDef, name: str, depth: int = 0) -> Class | None:
        """`self.checker`, which __init__ fills or which the class names: `checker: Checker`"""
        key = id(node), name
        if key not in self._attributes:
            self._attributes[key] = None  # for classes that hold each other
            for file, item in self.app.parents(path, node):
                for part in getattr(item, "body", []):
                    if isinstance(part, ast.Assign | ast.AnnAssign):
                        if t.dotted(targets(part)[0]) == name:
                            self._set(key, file, part, {}, depth)
                    elif isinstance(part, t.Function) and part.name == "__init__":
                        given = {a.arg: a for a in [*part.args.args, *part.args.kwonlyargs]}
                        for n in t.walk(part):
                            if isinstance(n, ast.Assign | ast.AnnAssign):
                                if t.dotted(targets(n)[0]) == f"self.{name}":
                                    self._set(key, file, n, given, depth)
        return self._attributes[key]

    def _set(self, key: tuple, file: str, node: ast.stmt, local: dict, depth: int) -> None:
        found = self.annotated(file, getattr(node, "annotation", None), depth + 1)
        found = found or self.of(file, node.value, None, local, depth + 1)
        self._attributes[key] = self._attributes[key] or found

    def real(self, path: str, node: ast.ClassDef, name: str) -> tuple[str, t.Function] | None:
        """The method. If it is only a plan (`raise NotImplementedError`), then the one of the only
        class that fills it in. With several, we don't know which one runs."""
        found = self.app.method(path, node, name)
        if not found or not _is_plan(found[1]):
            return found
        if self._made_from is None:
            self._made_from = {}
            for file, tree in self.app.trees.items():
                for item in t.everything(tree):
                    if isinstance(item, ast.ClassDef) and item.bases:
                        for _, parent in self.app.parents(file, item)[1:]:
                            self._made_from.setdefault(id(parent), []).append((file, item))
        key = id(node), name
        if key not in self._real:
            ways = [self.app.method(*x, name) for x in self._made_from.get(id(node), [])]
            ways = {id(x[1]): x for x in ways if x and not _is_plan(x[1])}
            self._real[key] = next(iter(ways.values())) if len(ways) == 1 else None
        return self._real[key]


def _plain(node: ast.expr) -> bool:
    """a.b.c, without a call in it"""
    while isinstance(node, ast.Attribute):
        node = node.value
    return isinstance(node, ast.Name)


def _is_plan(function: t.Function) -> bool:
    """A method without code: `...`, `pass` or `raise NotImplementedError`"""
    return all(
        isinstance(n, ast.Pass)
        or (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))
        or (isinstance(n, ast.Raise) and n.exc and "NotImplementedError" in t.dotted(n.exc))
        for n in function.body
    )
