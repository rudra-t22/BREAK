"""Threats 4 and 5: prices and quantities that the browser chooses.

Followed inside one function, from what the browser sent (request.json, request.form or a
pydantic model) to a charge, an order or a total. A pydantic model is often in another file,
so this is not a Semgrep rule.
"""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Repo

_SHOP = re.compile(r"(?i)stripe|razorpay|paypal|checkout|purchase|\border")
_PRICE = re.compile(r"(?i)(?!.*_id$).*(price|amount|total|cost|cents|fee)")
_QUANTITY = re.compile(r"(?i)^(\w*_)?(quantity|qty|count|seats|tickets|nights|guests|units)$")
# Where an amount goes: an argument or dict key of a call, or a variable that holds a total.
_SINK = re.compile(r"(?i)^(unit_amount(_decimal)?|amount(_total)?|price|total(_price|_amount)?)$")
_LIMITS = re.compile(r"\b(gt|ge)=|conint|confloat|PositiveInt|PositiveFloat|validator")


# A donation or a tip: the visitor is meant to choose the amount.
_GIFT = re.compile(r"(?i:donat|(?<![a-z])tips?(?![a-z]))|Tips?(?![a-z])")


def _models(trees: list) -> tuple[dict[str, set[str]], dict[str, dict]]:
    """Pydantic models: the fields with a lower limit, and where each number field is."""
    models: dict[str, set[str]] = {}
    places: dict[str, dict] = {}
    for path, text, tree in trees:
        lines = text.split("\n")
        for node in t.everything(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            bases = {t.dotted(b).split(".")[-1] for b in node.bases}
            if "BaseModel" not in bases and not bases & set(models):
                continue
            limited = set()
            numbers = places[node.name] = {}
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    source = "\n".join(lines[item.lineno - 1 : item.end_lineno])
                    if {"int", "float"} & t.names(item.annotation):
                        numbers[item.target.id] = (path, item.lineno)
                    if _LIMITS.search(source):
                        limited.add(item.target.id)
                elif isinstance(item, t.Function):  # a validator for some field
                    for d in item.decorator_list:
                        if isinstance(d, ast.Call) and "validator" in t.dotted(d):
                            limited |= {t.text_of(a) for a in d.args}
            models[node.name] = limited
    return models, places


class _Client:
    """Which values in one function come from the browser, and under which field name."""

    def __init__(self, function: t.Function, models: dict[str, set[str]], places: dict):
        self.where: dict[str, tuple[str, int]] = {}  # field -> its line in the model
        self.data: set[str] = set()  # variables that hold the whole request
        self.fields: dict[str, set[str]] = {}  # variable -> client fields inside it
        self.limited: set[str] = set()
        args = function.args
        for arg in [*args.args, *args.kwonlyargs]:
            model = t.dotted(arg.annotation) if arg.annotation else ""
            if model in models:
                self.data.add(arg.arg)
                self.limited |= models[model]
                self.where.update(places[model])
        for targets, value in t.assignments(function):
            found = self.read(value)
            if found:
                self.fields.update(dict.fromkeys(targets, found))
            elif t.DATABASE.search(t.dotted(value)):
                continue  # a row that we looked up is ours, not what the browser sent
            elif t.passes_on(value, self.data) and t.reads_request(value, self.data):
                self.data.update(targets)

    def read(self, value: ast.expr) -> set[str]:
        found = set()
        for node in ast.walk(value):
            if isinstance(node, ast.Name) and node.id in self.fields:
                found |= self.fields[node.id]
            elif isinstance(node, ast.Subscript) and t.reads_request(node.value, self.data):
                found.add(t.text_of(node.slice))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "get" and node.args:
                    if t.reads_request(node.func.value, self.data):
                        found.add(t.text_of(node.args[0]))
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id in self.data and node.value.id != "request":
                    found.add(node.attr)
        return {f for f in found if _PRICE.match(f) or _QUANTITY.match(f)}


def _sinks(function: t.Function):
    """(value, line, is it inside a call) for each place where an amount is used."""
    for node in t.walk(function):
        if isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg and (_SINK.match(k.arg) or k.arg == "quantity"):
                    yield k.value, k.value.lineno, True
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                name = t.text_of(key)
                if _SINK.match(name) or name == "quantity":
                    yield value, value.lineno, True
        elif isinstance(node, ast.Assign):
            if any(_SINK.match(t.dotted(target).split(".")[-1]) for target in node.targets):
                yield node.value, node.lineno, False
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            yield node, node.lineno, False


def _compared(function: t.Function, client: _Client) -> set[str]:
    """Fields that an `if` or assert compares, or that max() keeps above a minimum."""
    checked = set()
    for node in t.walk(function):
        ordered = isinstance(node, ast.Compare) and any(
            isinstance(op, ast.Lt | ast.LtE | ast.Gt | ast.GtE | ast.NotEq | ast.NotIn)
            for op in node.ops
        )
        if ordered or (isinstance(node, ast.Call) and t.dotted(node.func) in ("max", "abs")):
            fields = client.read(node)
            # `amount > 0` still lets the visitor pay 1 cent. Only our own price settles that.
            settles = isinstance(node, ast.Compare) and any(
                isinstance(op, ast.NotEq | ast.NotIn) for op in node.ops
            )
            checked |= fields if settles else {f for f in fields if _QUANTITY.match(f)}
    return checked


def _is_gift(function: t.Function) -> bool:
    words = [function.name, *(r.url for r in t.routes(function))]
    words += [t.dotted(a.annotation) for a in function.args.args if a.annotation]
    for node in t.walk(function):
        if isinstance(node, ast.keyword) and node.arg == "metadata":
            words += [t.text_of(n) for n in ast.walk(node.value)]
    return any(map(_GIFT.search, words))


def _finding(kind: str, path: str, line: int) -> Finding:
    if kind == "t04":
        message = (
            "The price comes from the browser, and anyone can change what their browser sends. "
            "A visitor could pay 1 cent for anything."
        )
        guidance = (
            "Let the browser send only the product's id. Look the price up on the server (in "
            "your database or a PRICES dictionary) and charge that."
        )
        cwe = "CWE-602: Client-Side Enforcement of Server-Side Security"
        rule = "t04.python-client-price"
    else:
        message = (
            "The quantity comes from the browser and nothing keeps it above zero. A negative "
            "quantity can lower the total or create money back."
        )
        guidance = (
            "Refuse anything below 1 on the server: `if quantity < 1: ...return an error`, or "
            "in pydantic `quantity: int = Field(ge=1, le=100)`."
        )
        cwe = "CWE-1284: Improper Validation of Specified Quantity in Input"
        rule = "t05.python-negative-quantity"
    return t.finding(rule, path, line, message, guidance, cwe, "A06:2025 Insecure Design")


def check(repo: Repo) -> list[Finding]:
    trees = list(t.trees(repo))
    models, places = _models(trees)
    found: set[tuple[str, str, int]] = set()  # (threat, file, line)
    for path, text, tree in trees:
        if not _SHOP.search(text):  # an "amount" in an expense tracker is the user's own
            continue
        for function in t.functions(tree):
            client = _Client(function, models, places)
            if not client.data and not client.fields and "request" not in t.names(function):
                continue
            compared = _compared(function, client)
            best: dict[str, tuple[bool, int]] = {}  # threat -> (not in a call, line)
            for value, line, in_call in _sinks(function):
                for field in client.read(value) - compared:
                    if _QUANTITY.match(field):
                        if field in client.limited:
                            continue
                        if field in client.where:  # the fix belongs in the model
                            found.add(("t05", *client.where[field]))
                            continue
                        kind = "t05"
                    elif _GIFT.search(field) or _is_gift(function):
                        continue
                    else:
                        kind = "t04"
                    # A price: where it is charged. A quantity: where it is first used.
                    rank = (kind == "t04" and not in_call, line)
                    best[kind] = min(best.get(kind, rank), rank)
            found.update((kind, path, line) for kind, (_, line) in best.items())
    return [_finding(*item) for item in sorted(found)]
