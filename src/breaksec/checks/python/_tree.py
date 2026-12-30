"""Helpers for the Python checks. The scanned code is only parsed, never imported or run."""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache

from breaksec.app_code import test_files
from breaksec.models import Finding, Label, Repo

Function = ast.FunctionDef | ast.AsyncFunctionDef
_HTTP = {"route", "get", "post", "put", "patch", "delete", "api_route"}


# A parsed file needs up to 300 times the memory of its text, so both of these are limited.
MAX_WORDS = 250_000  # in one file: 1 MB of ordinary code has about 125,000
MAX_KEPT = 500_000  # pieces of code in all files that we remember: about 200 MB
_WORD = re.compile(r"\w+|[(\[{]")
_kept: dict[str, ast.Module | None] = {}  # text -> tree
_count = {"pieces": 0}


def parse(text: str) -> ast.Module | None:
    """None if Python can't read it, or if it is too large. unreadable.py names such files."""
    if text not in _kept:
        tree = _parse(text)
        # The tree carries its own pieces, so they live as long as the tree. It isn't in the list
        # itself: such a circle would never be freed, because a scan runs without gc.
        pieces = tuple(ast.walk(tree))[1:] if tree else ()
        _count["pieces"] += len(pieces)
        if _count["pieces"] > MAX_KEPT:
            _kept.clear()
            _count["pieces"] = len(pieces)
            for function in (_walk_function, assignments, dotted):  # they hold parts of the trees
                function.cache_clear()
        if tree:
            tree.pieces = pieces
        _kept[text] = tree
    return _kept[text]


def _parse(text: str) -> ast.Module | None:
    if sum(1 for _ in _WORD.finditer(text)) > MAX_WORDS:
        return None
    try:
        with warnings.catch_warnings():  # odd escapes in scanned code must not print
            warnings.simplefilter("ignore")
            return ast.parse(text.removeprefix("\ufeff"))
    except (SyntaxError, RecursionError, ValueError):
        return None
    except MemoryError as error:
        # Code that is nested too deeply raises this too, with the message "... too complex to
        # parse". When memory really is short, it must end the check with a warning. Otherwise
        # this check would leave the file out, and unreadable.py, in another process, could read
        # it and say nothing.
        if "too complex" not in str(error):
            raise
        return None


_MIGRATION = re.compile(r"(^|/)migrations/\d{4}_[^/]*$")  # Django writes these itself


def trees(
    repo: Repo, words: re.Pattern | None = None, tests: bool = False
) -> Iterator[tuple[str, str, ast.Module]]:
    """(path, text, tree) of the app's Python files. Parsing is the slow part, so a check names
    the `words` that a file must have to matter. BREAK drops what is found in test code."""
    skipped = frozenset() if tests else test_files(repo)
    for path, text in repo.files.items():
        if not path.lower().endswith(".py") or path in skipped or _MIGRATION.search(path):
            continue
        if (words is None or words.search(text)) and (tree := parse(text)):
            yield path, text, tree


def everything(tree: ast.Module) -> tuple[ast.AST, ...]:
    """Every piece of the file. All checks need this, so parse() reads it once."""
    return tree.pieces


def functions(tree: ast.Module) -> list[Function]:
    return [node for node in everything(tree) if isinstance(node, Function)]


def script(tree: ast.Module) -> Function:
    """The code outside all functions, as one function. A Streamlit page is such a script."""
    made = ast.parse("def script(): pass").body[0]
    made.body = [n for n in tree.body if not isinstance(n, Function | ast.ClassDef)] or made.body
    return made


def walk(root: ast.AST) -> tuple[ast.AST, ...]:
    """Like ast.walk, but not into functions defined inside: each of those is looked at by itself.
    So every line is read once, and a hostile file with 90 nested functions stays quick."""
    if isinstance(root, Function):
        return _walk_function(root)
    return _walk(root)


def _walk(root: ast.AST) -> tuple[ast.AST, ...]:
    nodes = [root]
    for node in nodes:  # the list grows while we read it
        for name in node._fields:
            value = getattr(node, name, None)
            for child in value if isinstance(value, list) else (value,):
                if isinstance(child, ast.AST) and not isinstance(child, Function):
                    nodes.append(child)
    return tuple(nodes)


_walk_function = lru_cache(maxsize=512)(_walk)  # several checks read the same function


@lru_cache(maxsize=50_000)  # the checks ask for the same names many times
def dotted(node: ast.AST) -> str:
    """`app.route("/x")` -> "app.route", `User.query.get` -> "User.query.get"."""
    parts = []
    while isinstance(node, ast.Attribute | ast.Call | ast.Subscript | ast.Await):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
        node = node.func if isinstance(node, ast.Call) else node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def names(node: ast.AST) -> set[str]:
    """Every variable, attribute and keyword name in this piece of code."""
    found = set()
    for child in walk(node):
        if isinstance(child, ast.Name):
            found.add(child.id)
        elif isinstance(child, ast.Attribute) and dotted(child) != "db.session":
            found.add(child.attr)
        elif isinstance(child, ast.keyword) and child.arg:
            found.add(child.arg)
        elif isinstance(child, ast.arg):
            found.add(child.arg)
    return found


def last_name(node: ast.AST | None) -> str:
    """The field that is read: line.bags, line["bags"], int(form.get("bags")) -> "bags"."""
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
            return text_of(node.args[0])
        return last_name(node.args[0]) if node.args and isinstance(node.func, ast.Name) else ""
    if isinstance(node, ast.Subscript):
        return text_of(node.slice)
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def text_of(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


@dataclass(frozen=True)
class Route:
    url: str
    owner: str  # the app, blueprint or router: "app" in @app.route
    call: ast.Call


def routes(function: Function) -> list[Route]:
    """The @app.route("/x") and @router.get("/x") decorators of a function."""
    found = []
    for d in function.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _HTTP:
            url = text_of(d.args[0] if d.args else keyword(d, "path"))
            if url.startswith("/") or url == "":
                found.append(Route(url, dotted(d.func.value), d))
    return found


@lru_cache(maxsize=512)
def assignments(function: Function) -> list[tuple[list[str], ast.expr]]:
    """(names, value) for each `a = value`, `for a in value` and `with value as a`, in order."""
    found = []
    for node in walk(function):
        if isinstance(node, ast.Assign):
            found.append((node.lineno, node.targets, node.value))
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr | ast.AugAssign) and node.value:
            found.append((node.lineno, [node.target], node.value))
        elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
            found.append((node.iter.lineno, [node.target], node.iter))
        elif isinstance(node, ast.withitem) and node.optional_vars:
            found.append((node.context_expr.lineno, [node.optional_vars], node.context_expr))
    found.sort(key=lambda item: item[0])
    result = []
    for _, targets, value in found:
        plain = [n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)]
        result.append((plain, value))
    return result


_REQUEST_DATA = re.compile(
    r"(?:^|\.)request\.(?:json|form|args|values|data|POST|GET|body|query_params|get_json)(?:\.|$)"
)


def reads_request(node: ast.AST, tainted: set[str]) -> bool:
    """Does this code use what the browser sent, directly or through a variable?"""
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in tainted:
            return True
        if isinstance(child, ast.Attribute) and _REQUEST_DATA.search(dotted(child)):
            return True
    return False


def passes_on(value: ast.expr, tainted: set[str]) -> bool:
    """Is the result still what the sender typed? data["items"] and name.strip() are.
    db.get(Product, item.id), Form(request.POST) and clean(name) are not."""
    if isinstance(value, ast.Await):
        value = value.value
    if not isinstance(value, ast.Call):
        return True
    if dotted(value).split(".")[-1] in ("str", "int", "float", "dict", "loads", "json", "get_json"):
        return True
    return isinstance(value.func, ast.Attribute) and reads_request(value.func.value, tainted)


# A chain that reads rows from the database: User.objects.get(..), db.query(X).first().
_DATABASE = re.compile(
    r"(^|\.)(query|objects|execute|exec|scalars?)(\.|$)|get_object_or_404|get_or_404"
    r"|\.(first|one|one_or_none|scalar_one|scalar_one_or_none|fetchone|fetchall)$|^db\.get$"
    r"|\.find_one\w{0,20}$|^db\.\w{1,60}\.find(\.|$)"  # MongoDB
)


def reads_database(node: ast.AST) -> bool:
    node = node.value if isinstance(node, ast.Await) else node
    name = dotted(node)
    # session.get(Order, 5) reads a row. session.get("user_id") is Flask's cookie.
    if isinstance(node, ast.Call) and name.endswith("session.get") and len(node.args) > 1:
        return dotted(node.args[0]).split(".")[-1][:1].isupper()
    return bool(_DATABASE.search(name))


def view_arguments(function: Function) -> list[str]:
    """The names of a function's parameters, without the `self` of a class view's method."""
    found = [a.arg for a in function.args.args]
    return found[1:] if found[:1] == ["self"] else found


def is_view(function: Function) -> bool:
    """A Flask or FastAPI route, or a Django view: def page(request, ...)."""
    return bool(routes(function)) or view_arguments(function)[:1] == ["request"]


def finding(
    rule: str, path: str, line: int, message: str, guidance: str, cwe: str, owasp: str,
    label: Label = Label.DETECT_ONLY,
) -> Finding:  # fmt: skip
    return Finding(f"breaksec.{rule}", path, line, message, guidance, label, cwe, owasp)
