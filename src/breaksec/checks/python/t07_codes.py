"""Threat 7: a coupon, gift card or reward that two requests at once can use twice.

The code reads whether it was used and then writes that it is. Two requests can both read
"not used" before either writes, unless a lock, a unique constraint or one conditional update
stops the second one.
"""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.checks.python._app import read_app
from breaksec.models import Finding, Label, Repo

_CODE = re.compile(r"(?i)coupon|voucher|gift|promo|reward|redeem|referral|invite|discount|claim")
_WORDS = re.compile(_CODE.pattern + r"|Use\b|Uses\b|Usage|Redemption")
_STATE = re.compile(r"(?i)used|redeem|claim|\buses|remaining|active")
# The class or table that records each use.
_USE_CLASS = re.compile(r"(Use|Usage|Redemption|Claim|Redeemed\w{0,20})s?$")
_USE_TABLE = re.compile(
    r"(?i)\s*insert\s+into\s+(\w{0,40}(?:_uses?|usage|redemption|claim)\w{0,20})"
)
_SET_USED = re.compile(r"(?is)\s*update\s+\w{1,60}\s+set\s.{0,300}?(used|claimed|redeemed|uses)")
_GUARD = re.compile(r"(?i)select_for_update|with_for_update|\bfor update\b|IntegrityError")
_UNIQUE = re.compile(r"UniqueConstraint|unique_together|unique=True|OneToOneField|(?i:unique ?\()")


def _unique(trees: list, repo: Repo) -> set[str]:
    """Classes and tables where the database itself refuses a second row."""
    found = set()
    for _, text, tree in trees:
        lines = text.split("\n")
        for node in t.everything(tree):
            if isinstance(node, ast.ClassDef) and _USE_CLASS.search(node.name):
                if _UNIQUE.search("\n".join(lines[node.lineno - 1 : node.end_lineno])):
                    found.add(node.name)
    for text in repo.files.values():
        for table, columns in re.findall(
            r"(?i)create table (?:if not exists )?(\w{1,60})\s*\(([^;]{0,2000})", text
        ):
            if re.search(r"(?i)unique|primary key ?\(", columns):
                found.add(table.lower())
    return found


_MONGO_UPDATE = re.compile(r"\.(update_one|find_one_and_update)$")


def _keys(value: ast.expr) -> list[ast.expr]:
    return [k for n in ast.walk(value) if isinstance(n, ast.Dict) for k in n.keys if k]


def _sql(value: ast.expr) -> str:
    """The SQL in execute("update ..") and execute(text("update .."))."""
    inside = value.args[0] if isinstance(value, ast.Call) and value.args else value
    return t.text_of(inside)


def _conditional(function: t.Function) -> bool:
    """One statement that changes the row only if it is still unused, and the result is read."""
    read = []  # values that are kept or tested
    for node in t.walk(function):
        if isinstance(node, ast.Assign | ast.NamedExpr | ast.Return) and node.value:
            read.append(node.value)
        elif isinstance(node, ast.If):
            read.append(node.test)
    for node in (n for value in read for n in ast.walk(value)):
        if not isinstance(node, ast.Call):
            continue
        name = t.dotted(node.func)
        if name.endswith(".update") and re.search(r"(^|\.)(filter|filter_by|where)\.", name):
            chain = node.func
            if any(_STATE.search(n) for n in t.names(chain)):
                return True
        elif _MONGO_UPDATE.search(name) and node.args:
            if any(_STATE.search(t.text_of(k)) for k in _keys(node.args[0])):
                return True
        elif re.search(r"(^|\.)table\.update\.", name):  # .update(..).eq("used", False)
            tested = [a for n in ast.walk(node) if t.dotted(n).endswith((".eq", ".is_"))
                      for a in getattr(n, "args", [])[:1]]  # fmt: skip
            if any(_STATE.search(t.text_of(a)) for a in tested):
                return True
        elif name.endswith("execute") and node.args:
            sql = _sql(node.args[0])
            if _SET_USED.match(sql) and _STATE.search(sql.lower().partition(" where ")[2]):
                return True
    return False


def _records(function: t.Function, unique: set[str]):
    """(line) for each write that records that the code was used."""
    rows: set[str] = set()  # variables that hold a row from the database
    for targets, value in t.assignments(function):
        if t.reads_database(value):
            rows.update(targets[:1])
    saves = {}
    for node in t.walk(function):
        if isinstance(node, ast.Call) and t.dotted(node.func).endswith(".save"):
            saves[t.dotted(node.func)[:-5]] = node.lineno
    for node in t.walk(function):
        if isinstance(node, ast.Call):
            name = t.dotted(node.func)
            parts = name.split(".")
            if parts[-1] == "create" and parts[0] not in unique and _USE_CLASS.search(parts[0]):
                yield node.lineno
            elif parts[-1] == "add" and node.args:
                made = t.dotted(node.args[0])
                if isinstance(node.args[0], ast.Call) and _USE_CLASS.search(made):
                    if made not in unique:
                        yield node.lineno
                elif parts[0] in rows and _STATE.search(name):  # card.used_by.add(user)
                    yield node.lineno
            elif _MONGO_UPDATE.search(name) and len(node.args) > 1:
                if any(_STATE.search(t.text_of(k)) for k in _keys(node.args[1])):
                    yield node.lineno
            elif name.endswith("table.update") and node.args:  # Supabase
                if any(_STATE.search(t.text_of(k)) for k in _keys(node.args[0])):
                    yield node.lineno
            elif parts[-1] == "execute" and node.args:
                sql = _sql(node.args[0])
                inserted = _USE_TABLE.match(sql)
                if _SET_USED.match(sql) or (inserted and inserted[1].lower() not in unique):
                    yield node.lineno
        elif isinstance(node, ast.Assign | ast.AugAssign):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Attribute) and _STATE.search(target.attr):
                    if t.dotted(target.value) in rows:
                        yield saves.get(t.dotted(target.value), node.lineno)


def _looks_first(function: t.Function) -> bool:
    """An `if` that asks what the database says: was this code used already?"""
    rows = set()
    for targets, value in t.assignments(function):
        if t.reads_database(value):
            rows.update(targets)
    for node in t.walk(function):
        if isinstance(node, ast.If):
            test = node.test
            if rows & {n.id for n in ast.walk(test) if isinstance(n, ast.Name)}:
                return True
            if any(t.reads_database(n) for n in ast.walk(test)):
                return True
    return False


def check(repo: Repo) -> list[Finding]:
    trees = list(t.trees(repo, _WORDS))
    unique = _unique(trees, repo)
    app = read_app(tuple(trees))
    views = [f for _, _, tree in trees for f in t.functions(tree) if t.is_view(f)]
    services = {id(helper) for view in views for _, _, helper in app.helpers(view)}
    findings = []
    for path, text, tree in trees:
        if not _CODE.search(text):
            continue
        lines = text.split("\n")
        for function in t.functions(tree):
            if not t.is_view(function) and id(function) not in services:
                continue
            words = [function.name, *(r.url for r in t.routes(function)), *t.names(function)]
            decorators = " ".join(t.dotted(d) for d in function.decorator_list)
            if not any(map(_CODE.search, words)) or re.search("admin|staff", decorators):
                continue
            source = "\n".join(lines[function.lineno - 1 : function.end_lineno])
            if _GUARD.search(source) or _conditional(function) or not _looks_first(function):
                continue
            stored = sorted(_records(function, unique))
            if not stored:
                continue
            findings.append(
                t.finding(
                    "t07.python-redeem-twice", path, stored[0],
                    "This checks whether a code was used and then stores that it is. Two "
                    "requests sent at the same moment can both pass the check and use it twice.",
                    "Let the database refuse the second one: a unique constraint on the table "
                    "of uses, or one update that only changes an unused row "
                    "(.filter(used=False).update(used=True), then check that it changed 1 row), "
                    "or lock the row with select_for_update() inside a transaction.",
                    "CWE-362: Concurrent Execution using Shared Resource with Improper "
                    "Synchronization ('Race Condition')",
                    "A06:2025 Insecure Design",
                    Label.MANUAL_CHECK,
                )
            )  # fmt: skip
    return findings
