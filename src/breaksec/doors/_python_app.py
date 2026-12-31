"""Find the Python code that a name means: `views.rent` in urls.py is a function in views.py."""

from __future__ import annotations

import ast
import re
from collections import Counter
from posixpath import commonprefix, dirname

from breaksec.checks.python import _tree as t
from breaksec.models import Repo

Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
Assignment = ast.Assign | ast.AnnAssign | ast.AugAssign
_MAX_STEPS = 6  # how often a name can be imported from one file into the next
_KEPT = re.compile(r"(^|\.)app\.state\.\w{1,60}$")
# Methods that every library has: `x.update()` must not lead to an update() of this app.
_ANY_LIBRARY = re.compile(
    r"^(.{1,4}|filter|first|commit|execute|create|update|delete|append|extend|remove|clear|items|values"
    r"|count|format|split|strip|lower|upper|index|close|write|start|query|order_by|exists|flush|refresh"
    r"|encode|decode|is_valid|validate|dispatch|render|select|insert|fetch\w{0,5}|table)$"
)


def targets(node: ast.stmt) -> list[ast.expr]:
    """What gets a value here: `a` and `b` in a = b = 1"""
    return node.targets if isinstance(node, ast.Assign) else [node.target]


class PythonApp:
    def __init__(self, repo: Repo) -> None:
        self.trees = {path: tree for path, _, tree in t.trees(repo)}
        self.values: dict[str, dict[str, ast.AST]] = {}  # file -> name -> definition or value
        self.imports: dict[str, dict[str, str]] = {}  # file -> name -> "module.name"
        self.modules: dict[str, list[str]] = {}  # "app.deps" and "deps" -> files
        self.methods: dict[str, list[tuple[str, t.Function]]] = {}
        self.annotations: dict[tuple[str, str], ast.expr] = {}  # passes: Passes = make()
        self.kept: dict[str, tuple[str, ast.expr]] = {}  # app.state.passes = Passes()
        self.texts: dict[str, set[str]] = {}  # API_PREFIX = "/api" in any file or class
        self.class_of: dict[int, ast.ClassDef] = {}
        self.relative: set[tuple[str, str]] = set()  # (file, name) of `from .x import name`
        self.folders = {path.split("/")[0] for path in self.trees if "/" in path}
        for path, tree in self.trees.items():
            self._read(path, tree)
        self._name_the_root()

    def _read(self, path: str, tree: ast.Module) -> None:
        parts = path[:-3].split("/")
        if parts[-1] == "__init__":
            parts.pop()
        for i in range(len(parts)):
            self.modules.setdefault(".".join(parts[i:]), []).append(path)
        values = self.values[path] = {}
        todo = list(tree.body)
        for node in todo:  # the list grows: also what is inside `if` and `try`
            if isinstance(node, Definition):
                values[node.name] = node
                continue
            if isinstance(node, Assignment) and node.value:
                values.update((t.dotted(x), node.value) for x in targets(node))
                if isinstance(node, ast.AnnAssign):
                    self.annotations[path, t.dotted(node.target)] = node.annotation
            for name in ("body", "orelse", "handlers", "finalbody"):
                todo += getattr(node, name, [])
        imports = self.imports[path] = {}
        for node in t.everything(tree):
            if isinstance(node, ast.ImportFrom):
                module = _absolute(path, node)
                for a in node.names:
                    imports[a.asname or a.name] = f"{module}.{a.name}".lstrip(".")
                    if node.level:
                        self.relative.add((path, a.asname or a.name))
            elif isinstance(node, ast.Import):
                for a in node.names:
                    first = a.name.split(".")[0]
                    imports[a.asname or first] = a.name if a.asname else first
            elif isinstance(node, ast.ClassDef):
                for method in (n for n in node.body if isinstance(n, t.Function)):
                    self.class_of[id(method)] = node
                    self.methods.setdefault(method.name, []).append((path, method))
            elif isinstance(node, ast.Assign) and _KEPT.search(t.dotted(node.targets[0])):
                self.kept[t.dotted(node.targets[0]).split(".")[-1]] = (path, node.value)
            elif isinstance(node, Assignment) and (text := t.text_of(node.value)):
                for target in targets(node):
                    self.texts.setdefault(t.dotted(target).split(".")[-1], set()).add(text)

    def _name_the_root(self) -> None:
        """BREAK may run inside the package itself: then `app.db` is db.py, and nothing in the
        repo says "app". It is the first word of the most imports that fit when we leave it out."""
        if "__init__.py" not in self.trees:
            return
        used = [full.split(".") for names in self.imports.values() for full in names.values()]
        fits = (full[0] for full in used if ".".join(full[1:-1]) in self.modules)
        name = next((name for name, _ in Counter(fits).most_common(1)), "")
        if name and name not in self.modules:
            self.modules.update({f"{name}.{m}": files for m, files in self.modules.items()})
            self.modules[name] = ["__init__.py"]

    def module_file(self, module: str, near: str = "") -> str | None:
        """The file of `app.deps`. With several, the one that shares most folders with `near`.
        `import jwt` is the library, not app/jwt.py, if app/ is a package or somewhere else."""
        files = []
        for file in self.modules.get(module, [])[:50]:
            size = module.count(".") + (2 if file.endswith("/__init__.py") else 1)
            root = "/".join(file.split("/")[:-size])
            inside = f"{near}/".startswith(f"{root}/") and f"{root}/__init__.py" not in self.trees
            if not root or not near or inside:
                files.append(file)
        return max(files, key=lambda f: (len(commonprefix([f, near])), -len(f)), default=None)

    def trace(self, path: str, name: str) -> tuple[str, str]:
        """Follow imports: `deps.db` in main.py -> ("app/deps.py", "db"). The file is "" for a
        library, and then the name is the full one: "django.contrib.auth.views.LoginView"."""
        for _ in range(_MAX_STEPS):
            first, _, rest = name.partition(".")
            imports = self.imports.get(path, {})
            if first in self.values.get(path, {}) or not {first, "*"} & set(imports):
                return path, name
            full = imports[first] if first in imports else f"{imports['*'][:-1]}{first}"
            parts = f"{full}.{rest}".rstrip(".").split(".")
            for i in range(len(parts), 0, -1):
                file = self.module_file(".".join(parts[:i]), path)
                if file and file != path:
                    path, name = file, ".".join(parts[i:])
                    break
            else:
                return ("", ".".join(parts)) if first in imports else (path, name)
            if not name:
                return path, ""
        return path, name

    def find(self, path: str, name: str) -> tuple[str, ast.AST] | None:
        """(file, definition or value) of a name, also `Class.method`."""
        file, rest = self.trace(path, name)
        first, _, method = rest.partition(".")
        node = self.values.get(file, {}).get(first)
        if method:
            return self.member(file, node, method) if isinstance(node, ast.ClassDef) else None
        return (file, node) if node else None

    def missing(self, path: str, name: str) -> bool:
        """Is this imported from the app itself, but the code is not there to read?"""
        first = name.split(".")[0]
        if first not in self.imports.get(path, {}):
            return False
        file, rest = self.trace(path, name)
        if file:
            return bool(rest) and rest.split(".")[0] not in self.values.get(file, {})
        root = rest.split(".")[0]
        ours = root in self.folders or self.module_file(root, path) is not None
        return ours or (path, first) in self.relative

    def grows(self, path: str, name: str) -> bool:
        """Is something added to this list later on, with OPEN += [..] or OPEN.add("x")?"""
        adds = re.compile(rf"(^|\.){re.escape(name)}\.(add|append|extend|update|remove|discard)$")
        return any(
            isinstance(n, ast.AugAssign)
            and t.dotted(n.target) == name
            or isinstance(n, ast.Call)
            and adds.search(t.dotted(n))
            for n in t.everything(self.trees[path])
        )

    def library_name(self, path: str, name: str) -> str:
        """The full name of something that isn't in this repo, or ""."""
        file, full = self.trace(path, name)
        return "" if file and full.split(".")[0] in self.values.get(file, {}) else full

    def parents(self, path: str, node: ast.ClassDef) -> list[tuple[str, ast.ClassDef | str]]:
        """The class, and all classes it is made from, in the order that Python looks in them.
        A class of a library is only a name."""
        found: list[tuple[str, ast.ClassDef | str]] = []

        def add(file: str, item: ast.ClassDef) -> None:
            if (file, item) in found or len(found) > 40:
                return
            found.append((file, item))
            for base in item.bases:
                there = self.find(file, t.dotted(base))
                if there and isinstance(there[1], ast.ClassDef):
                    add(*there)
                else:
                    found.append((file, t.dotted(base).split(".")[-1]))

        add(path, node)
        return found

    def member(self, path: str, node: ast.ClassDef, name: str) -> tuple[str, ast.AST] | None:
        """A method, or the value of `name = ...`, in the class or in one that it is made from"""
        for file, item in self.parents(path, node):
            for part in getattr(item, "body", []):
                if isinstance(part, t.Function) and part.name == name:
                    return file, part
                if isinstance(part, ast.Assign | ast.AnnAssign) and part.value:
                    if t.dotted(targets(part)[0]) == name:
                        return file, part.value
        return None

    def method(self, path: str, node: ast.ClassDef, name: str) -> tuple[str, t.Function] | None:
        found = self.member(path, node, name)
        return found if found and isinstance(found[1], t.Function) else None

    def called(
        self, path: str, call: ast.Call, around: ast.ClassDef | None, known: bool
    ) -> tuple[str, t.Function] | None:
        """The function of this repo that a call runs. `known`: the call is on a row or a user,
        so also flask_login's current_user.follow() can be a method of this app."""
        name = t.dotted(call.func)
        first, _, last = name.rpartition(".")
        if first in ("self", "cls"):
            return self.method(path, around, last) if around else None
        base = call.func
        while isinstance(base, ast.Attribute):
            base = base.value
        if isinstance(base, ast.Name) and (found := self.find(path, name)):
            return found if isinstance(found[1], t.Function) else None
        if not first or _ANY_LIBRARY.match(last) or not (known or self.trace(path, name)[0]):
            return None  # a function of Python or of a library
        there = self.methods.get(last, [])  # `user.follow(..)`, if only one class has that
        return there[0] if len(there) == 1 else None

    def text(self, path: str, node: ast.AST | None) -> str | None:
        """The text in "/api", PREFIX, settings.PREFIX or f"{PREFIX}/users". None if unknown."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.JoinedStr | ast.BinOp):
            pieces = node.values if isinstance(node, ast.JoinedStr) else [node.left, node.right]
            pieces = [p.value if isinstance(p, ast.FormattedValue) else p for p in pieces]
            texts = [self.text(path, p) for p in pieces]
            return None if None in texts else "".join(texts)[:300]
        if isinstance(node, ast.Name | ast.Attribute):
            found = self.find(path, t.dotted(node))
            if found and isinstance(found[1], ast.Constant):
                return t.text_of(found[1]) or None
            known = self.texts.get(t.dotted(node).split(".")[-1], set())
            return next(iter(known)) if len(known) == 1 else None
        return None


def _absolute(path: str, node: ast.ImportFrom) -> str:
    """The module in `from ..deps import x`, seen from the root of the repo."""
    if not node.level:
        return node.module or ""
    folder = dirname(path).split("/") if dirname(path) else []
    folder = folder[: len(folder) - node.level + 1]
    return ".".join([*folder, *([node.module] if node.module else [])])
