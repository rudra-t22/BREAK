"""Find the Python code that a name means: `views.rent` in urls.py is a function in views.py."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from posixpath import dirname

from breaksec.checks.python import _tree as t
from breaksec.models import Repo

Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
_MAX_STEPS = 6  # how often a name can be imported from one file into the next
# Methods that every library has: `x.update_all()` with another meaning must not lead to our code.
_ANY_LIBRARY = re.compile(
    r"^(.{1,4}|filter|first|commit|execute|create|update|delete|append|extend|remove|clear|items|values|count"
    r"|format|split|strip|lower|upper|index|close|write|start|query|order_by|exists|flush|refresh|encode|decode"
    r"|is_valid|get_queryset|get_object|validate|dispatch|render|select|insert|fetch|fetchone|fetchall|table)$"
)


class PythonApp:
    def __init__(self, repo: Repo) -> None:
        self.trees = {path: tree for path, _, tree in t.trees(repo)}
        self.values: dict[str, dict[str, ast.AST]] = {}  # file -> name -> definition or value
        self.imports: dict[str, dict[str, str]] = {}  # file -> name -> "module.name"
        self.modules: dict[str, list[str]] = {}  # "app.deps" and "deps" -> files
        self.by_name: dict[str, list[tuple[str, t.Function]]] = {}
        self.texts: dict[str, set[str]] = {}  # API_PREFIX = "/api" in any file or class
        self.class_of: dict[int, ast.ClassDef] = {}
        for path, tree in self.trees.items():
            self._read(path, tree)

    def _read(self, path: str, tree: ast.Module) -> None:
        parts = path[:-3].split("/")
        if parts[-1] == "__init__":
            parts.pop()
        for i in range(len(parts)):
            self.modules.setdefault(".".join(parts[i:]), []).append(path)
        values = self.values[path] = {}
        for node in _top_level(tree.body):
            if isinstance(node, Definition):
                values[node.name] = node
            elif isinstance(node, ast.Assign | ast.AnnAssign) and node.value:
                for target in getattr(node, "targets", None) or [node.target]:
                    if isinstance(target, ast.Name):
                        values[target.id] = node.value
        imports = self.imports[path] = {}
        for node in t.everything(tree):
            if isinstance(node, ast.ImportFrom):
                module = _absolute(path, node)
                for a in node.names:
                    imports[a.asname or a.name] = f"{module}.{a.name}".lstrip(".")
            elif isinstance(node, ast.Import):
                for a in node.names:
                    imports[a.asname or a.name.split(".")[0]] = (
                        a.name if a.asname else (a.name.split(".")[0])
                    )
            elif isinstance(node, t.Function):
                self.by_name.setdefault(node.name, []).append((path, node))
            elif isinstance(node, ast.ClassDef):
                self.class_of.update((id(n), node) for n in node.body if isinstance(n, t.Function))
            elif isinstance(node, ast.Assign | ast.AnnAssign) and (text := t.text_of(node.value)):
                for target in getattr(node, "targets", None) or [node.target]:
                    self.texts.setdefault(t.dotted(target).split(".")[-1], set()).add(text)

    def module_file(self, module: str, near: str = "") -> str | None:
        """The file of `app.deps`. With several, the one that shares most folders with `near`.
        `import jwt` is the library, not app/jwt.py, if app/ is a package or somewhere else."""
        files = []
        for file in self.modules.get(module, [])[:50]:
            size = module.count(".") + (2 if file.endswith("/__init__.py") else 1)
            root = "/".join(file.split("/")[:-size])
            if (
                not root
                or not near
                or (f"{near}/".startswith(f"{root}/") and f"{root}/__init__.py" not in self.trees)
            ):
                files.append(file)
        return max(files, key=lambda f: (_shared(f, near), -len(f)), default=None)

    def trace(self, path: str, name: str) -> tuple[str, str]:
        """Follow imports: `deps.db` in main.py -> ("app/deps.py", "db"). The file is "" for a
        library, and then the name is the full one: "django.contrib.auth.views.LoginView"."""
        for _ in range(_MAX_STEPS):
            first, _, rest = name.partition(".")
            if first in self.values.get(path, {}) or first not in self.imports.get(path, {}):
                return path, name
            full = self.imports[path][first] + (f".{rest}" if rest else "")
            parts = full.split(".")
            for i in range(len(parts), 0, -1):
                file = self.module_file(".".join(parts[:i]), path)
                if file and file != path:
                    path, name = file, ".".join(parts[i:])
                    break
            else:
                return "", full
            if not name:
                return path, ""
        return path, name

    def find(self, path: str, name: str) -> tuple[str, ast.AST] | None:
        """(file, definition or value) of a name, also `Class.method`."""
        file, rest = self.trace(path, name)
        first, _, method = rest.partition(".")
        node = self.values.get(file, {}).get(first)
        if node is None:
            return None
        if method and isinstance(node, ast.ClassDef):
            return self.method(file, node, method)
        return None if method else (file, node)

    def library_name(self, path: str, name: str) -> str:
        """The full name of something that isn't in this repo, or ""."""
        file, full = self.trace(path, name)
        if not file:
            return full
        return full if full.split(".")[0] not in self.values.get(file, {}) else ""

    def parents(self, path: str, node: ast.ClassDef) -> list[tuple[str, ast.ClassDef | str]]:
        """The class, and all classes it is made from, in the order that Python looks in them.
        A class of a library is only a name."""
        found: list[tuple[str, ast.ClassDef | str]] = []
        seen: set[int] = set()

        def add(file: str, item: ast.ClassDef) -> None:
            if id(item) in seen or len(seen) > 40:
                return
            seen.add(id(item))
            found.append((file, item))
            for base in item.bases:
                there = self.find(file, t.dotted(base))
                if there and isinstance(there[1], ast.ClassDef):
                    add(*there)
                else:
                    found.append((file, t.dotted(base).split(".")[-1]))

        add(path, node)
        return found

    def method(self, path: str, node: ast.ClassDef, name: str) -> tuple[str, t.Function] | None:
        for file, item in self.parents(path, node):
            for part in getattr(item, "body", []):
                if isinstance(part, t.Function) and part.name == name:
                    return file, part
        return None

    def attribute(self, path: str, node: ast.ClassDef, name: str) -> tuple[str, ast.expr] | None:
        """The value of `name = ...` in the class or in a class that it is made from."""
        for file, item in self.parents(path, node):
            for part in getattr(item, "body", []):
                if isinstance(part, ast.Assign) and t.dotted(part.targets[0]) == name:
                    return file, part.value
                if isinstance(part, ast.AnnAssign) and t.dotted(part.target) == name and part.value:
                    return file, part.value
        return None

    def called(
        self, path: str, call: ast.Call, around: ast.ClassDef | None, on_row: bool = False
    ) -> tuple[str, t.Function] | None:
        """The function of this repo that a call runs. `on_row`: the call is on a row or a user,
        so also flask_login's current_user.follow() can be a method of this app."""
        parts, node = [], call.func
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            name = ".".join([node.id, *reversed(parts)])
            if node.id in ("self", "cls"):
                found = self.method(path, around, parts[0]) if around and len(parts) == 1 else None
            else:
                found = self.find(path, name)
            if found:
                return found if isinstance(found[1], t.Function) else None
            if not parts or not (on_row or self.trace(path, name)[0]):
                return None  # a function of Python or of a library
        # `user.follow(..)`: there is only one method with this name.
        there = self.by_name.get(parts[0], []) if parts else []
        there = [f for f in there[:50] if id(f[1]) in self.class_of]
        if len(there) == 1 and not _ANY_LIBRARY.match(parts[0]):
            return there[0]
        return None

    def text(self, path: str, node: ast.AST | None) -> str | None:
        """The text in "/api", PREFIX, settings.PREFIX or f"{PREFIX}/users". None if unknown."""
        if node is None:
            return ""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.JoinedStr | ast.BinOp):
            pieces = node.values if isinstance(node, ast.JoinedStr) else [node.left, node.right]
            texts = [
                self.text(path, p.value if isinstance(p, ast.FormattedValue) else p) for p in pieces
            ]
            return None if None in texts else "".join(texts)[:300]
        if isinstance(node, ast.Call) and t.dotted(node).endswith("get_script_prefix"):
            return "/"  # Django: the address of the whole app
        if isinstance(node, ast.Name | ast.Attribute):
            found = self.find(path, t.dotted(node))
            if found and isinstance(found[1], ast.Constant):
                return t.text_of(found[1]) or None
            known = self.texts.get(t.dotted(node).split(".")[-1], set())
            return next(iter(known)) if len(known) == 1 else None
        return None


def _top_level(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """The statements of a file, also inside `if` and `try`."""
    todo = list(body)
    for node in todo:  # the list grows
        yield node
        for name in ("body", "orelse", "handlers", "finalbody"):
            if not isinstance(node, Definition):
                todo += getattr(node, name, [])


def _absolute(path: str, node: ast.ImportFrom) -> str:
    """The module in `from ..deps import x`, seen from the root of the repo."""
    if not node.level:
        return node.module or ""
    folder = dirname(path).split("/") if dirname(path) else []
    folder = folder[: len(folder) - node.level + 1]
    return ".".join([*folder, *([node.module] if node.module else [])])


def _shared(a: str, b: str) -> int:
    count = 0
    for one, two in zip(a.split("/"), b.split("/"), strict=False):
        if one != two:
            break
        count += 1
    return count
