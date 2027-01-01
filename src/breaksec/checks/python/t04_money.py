"""Threats 4 and 5: prices and quantities that the browser chooses.

Followed inside one function, from what the browser sent (request.json, request.form or a
pydantic model) to a charge, an order or a total. A pydantic model is often in another file,
so this is not a Semgrep rule.
"""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Label, Repo

_SHOP = re.compile(
    r"(?i)stripe|razorpay|paypal|checkout|purchase|\border|cart|basket|booking|reserv"
    r"|price_per|unit_price"
)
# The record of something that a visitor buys: its price must never come from the browser.
_BOUGHT = re.compile(
    r"(?i)cart|basket|order(?!_?by)|booking|reservation|purchase|rental|\bloan|ticket|line_?item"
)
# People who may set prices: in a function's name or address, or as a folder.
_STAFF = re.compile(r"(?i)admin|staff|seller|vendor|merchant|manager")
_STAFF_FOLDER = re.compile(
    r"(?i)(^|/)(admin|staff|control|back_?office|management|seller|vendor)s?(/|\.py$)"
)
# For staff in a shop system, but in a small app often the page of every customer.
_DASHBOARD = re.compile(r"(?i)(^|/)dashboards?(/|\.py$)")
# Who offers something for sale: Honey(price=price, seller_id=current_user.id)
_SELLER = re.compile(r"(?i)(seller|vendor|merchant|owner|host|landlord|maker|creator)(_?id)?$")
_OFFERED_PRICE = re.compile(r"(?i)(\w+_)?price(_\w+)?$")
# What a buyer makes, whoever it belongs to
_PAYS = re.compile(r"(?i)subscri|payment|invoice|charge|transaction|sale|bid|plan|checkout|session")
# order.payments.filter(amount=5) looks for a price; it doesn't set one.
_SEARCHES = re.compile(r"(^|\.)(filter|filter_by|exclude|get|where|annotate|aggregate)$")
# Only files with one of these can matter: a shop, a form or model, or a price times something.
_WORDS = re.compile(
    _SHOP.pattern + r"|BaseModel|Form\b|Serializer|Constraint|models\.Positive"
    r"|(price|amount|total|cost|cents|fee)[^\n]{0,100}\*|\*[^\n]{0,100}(price|cost|cents|fee)"
)
# What a price is multiplied by is a quantity, unless it is one of these.
_NO_QUANTITY = re.compile(r"(?i)rate|percent|pct|tax|vat|discount|factor|ratio|exchange|scale|100")
_PRICE = re.compile(r"(?i)(?!.*_id$).*(price|amount|total|cost|cents|fee)")
_QUANTITY = re.compile(r"(?i)^(\w*_)?(quantity|qty|count|seats|tickets|nights|guests|units)$")
# Where an amount goes: an argument or dict key of a call, or a variable that holds a total.
_SINK = re.compile(r"(?i)^(unit_amount(_decimal)?|amount(_total)?|price|total(_price|_amount)?)$")
_LIMITS = re.compile(
    r"\b(gt|ge|min_value)=|conint|confloat|PositiveInt|PositiveFloat|validator|ChoiceField"
)
_CONSTRAINT = re.compile(r"CheckConstraint\(([^\n]{0,200})|(\w{1,60}) = models\.Positive")


_STORES = {"commit", "save", "create", "add", "insert_one", "update_one", "insert", "execute"}
_STORES |= {"session"}
# A donation or a tip: the visitor is meant to choose the amount.
_GIFT = re.compile(r"(?i:donat|(?<![a-z])tips?(?![a-z]))|Tips?(?![a-z])")


def _could_count(word: str) -> bool:
    return bool(word) and not _PRICE.match(word) and not _NO_QUANTITY.search(word)


def _multiplied(nodes) -> set[str]:
    """The names that a price is multiplied by."""
    words = set()
    for node in nodes:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            for price, other in ((node.left, node.right), (node.right, node.left)):
                if _PRICE.match(t.last_name(price)) and _could_count(t.last_name(other)):
                    words.add(t.last_name(other))
    return words


def _read_names(value: ast.expr) -> set[str]:
    """The names of the fields that an expression reads: data["jars"] and form.get("jars")."""
    names = set()
    for node in ast.walk(value):
        if isinstance(node, ast.Subscript):
            names.add(t.text_of(node.slice))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "get" and node.args:
                names.add(t.text_of(node.args[0]))
    return set(filter(_could_count, names))


def _quantity_words(trees: list) -> set[str]:
    """The app's own words for "how many": price * line.bags makes "bags" one of them."""
    words = set()
    for _, text, tree in trees:
        if "*" not in text:
            continue
        words |= _multiplied(t.everything(tree))
        # n = request.form.get("jars"), then price * n: the browser's word for it is "jars".
        for function in t.functions(tree):
            counted = _multiplied(t.walk(function))
            for targets, value in t.assignments(function):
                if counted.intersection(targets):
                    words |= _read_names(value)
    return words


def _limited_in_database(trees: list) -> set[str]:
    """Columns that the database itself keeps above a minimum."""
    found = _CONSTRAINT.findall("\n".join(text for _, text, _ in trees))
    return {word for parts in found for part in parts for word in re.findall(r"\w+", part)}


def _models(trees: list) -> tuple[dict[str, set[str]], dict[str, dict]]:
    """Pydantic models and Django forms: the fields with a lower limit, and where each number
    field of a pydantic model is."""
    models: dict[str, set[str]] = {}
    places: dict[str, dict] = {}
    for path, text, tree in trees:
        lines = text.split("\n")
        for node in t.everything(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            bases = {t.dotted(b).split(".")[-1] for b in node.bases}
            is_form = any(b.endswith(("Form", "Serializer")) for b in bases)
            if not is_form and "BaseModel" not in bases and not bases & set(models):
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
                elif isinstance(item, ast.Assign):  # seats = forms.IntegerField(min_value=1)
                    if _LIMITS.search("\n".join(lines[item.lineno - 1 : item.end_lineno])):
                        limited.add(t.dotted(item.targets[0]))
                elif isinstance(item, t.Function):  # a validator for some field
                    limited.add(item.name.removeprefix("clean_").removeprefix("validate_"))
                    for d in item.decorator_list:
                        if isinstance(d, ast.Call) and "validator" in t.dotted(d):
                            limited |= {t.text_of(a) for a in d.args}
            models[node.name] = limited
    return models, places


class _Client:
    """Which values in one function come from the browser, and under which field name."""

    def __init__(self, function: t.Function, models: dict, places: dict, words: set[str]):
        self.words = words  # the app's own names for a quantity
        self.where: dict[str, tuple[str, int]] = {}  # field -> its line in the model
        self.data: set[str] = set()  # variables that hold the whole request
        self.fields: dict[str, set[str]] = {}  # variable -> client fields inside it
        self.limited: set[str] = set()
        self.forms: set[str] = set()  # variables that hold a form of this app
        args = function.args
        for arg in [*args.args, *args.kwonlyargs]:
            model = t.dotted(arg.annotation) if arg.annotation else ""
            if model in models:
                self.data.add(arg.arg)
                self.limited |= models[model]
                self.where.update(places[model])
        for targets, value in t.assignments(function):
            made = t.dotted(value) if isinstance(value, ast.Call) else ""
            if made in models:  # form = ReserveForm(request.POST)
                self.limited |= models[made]
                self.forms.update(targets)
                continue
            found = self.read(value)
            if found:
                self.fields.update(dict.fromkeys(targets, found))
            elif self.is_checked_form(value):
                self.data.update(targets)
            elif t.reads_database(value):
                continue  # a row that we looked up is ours, not what the browser sent
            elif t.passes_on(value, self.data) and t.reads_request(value, self.data):
                self.data.update(targets)

    def read(self, value: ast.expr) -> set[str]:
        found = set()
        for node in ast.walk(value):
            if isinstance(node, ast.Name) and node.id in self.fields:
                found |= self.fields[node.id]
            elif isinstance(node, ast.Subscript) and self.sent(node.value):
                found.add(t.text_of(node.slice))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "get" and node.args:
                    if self.sent(node.func.value):
                        found.add(t.text_of(node.args[0]))
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id in self.data and node.value.id != "request":
                    found.add(node.attr)
        return set(filter(self.amount, found))

    def amount(self, field: str) -> bool:
        return bool(_PRICE.match(field)) or self.is_quantity(field)

    def is_checked_form(self, value: ast.expr) -> bool:
        """form.cleaned_data still holds the price that the visitor chose. Only for a form that
        this function fills itself: elsewhere we can't see who may use it."""
        form, _, last = t.dotted(value).partition(".")
        return form in self.forms and last in ("cleaned_data", "validated_data")

    def sent(self, value: ast.expr) -> bool:
        return self.is_checked_form(value) or t.reads_request(value, self.data)

    def is_quantity(self, field: str) -> bool:
        return bool(_QUANTITY.match(field)) or field in self.words


def _sinks(function: t.Function, words: set[str]):
    """(value, line, is it inside a call, are we sure) for each place where an amount is used."""
    bought = set()  # line = CartLine(...) or line = db.get(CartLine, 5)
    for names, value in t.assignments(function):
        models = {n for n in t.names(value) if n[:1].isupper()}
        if any(map(_BOUGHT.search, models)):
            bought.update(names)

    def amount(name: str) -> bool:
        return bool(_PRICE.match(name)) or name == "quantity" or name in words

    by_staff = _STAFF.search(" ".join([function.name, *(r.url for r in t.routes(function))]))
    for node in t.walk(function):
        if isinstance(node, ast.Call):
            called = t.dotted(node.func)
            if _SEARCHES.search(called):
                continue
            # Order(..) and Order.objects.create(..) make a record; cancel_order(..) doesn't.
            record = not by_staff and called[:1].isupper() and _BOUGHT.search(called)
            for k in node.keywords:
                if k.arg and (_SINK.match(k.arg) or k.arg == "quantity"):
                    yield k.value, k.value.lineno, not called.endswith("objects.create"), True
                elif k.arg and record and amount(k.arg):
                    yield k.value, k.value.lineno, False, False
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                name = t.text_of(key)
                if _SINK.match(name) or name == "quantity":
                    yield value, value.lineno, True, True
        elif isinstance(node, ast.Assign):
            if any(_SINK.match(t.dotted(target).split(".")[-1]) for target in node.targets):
                yield node.value, node.lineno, False, True
                continue
            for target in node.targets:  # line.unit_cents = ..., order["bags"] = ...
                if isinstance(target, ast.Attribute | ast.Subscript) and not by_staff:
                    if t.dotted(target.value) in bought and amount(t.last_name(target)):
                        yield node.value, node.lineno, False, False
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            yield node, node.lineno, False, True


def _compared(function: t.Function, client: _Client) -> set[str]:
    """Fields that an `if` or assert compares, or that max() keeps above a minimum."""
    checked = set()
    for node in t.walk(function):
        ordered = isinstance(node, ast.Compare) and any(
            isinstance(op, ast.Lt | ast.LtE | ast.Gt | ast.GtE | ast.NotEq | ast.NotIn)
            for op in node.ops
        )
        if ordered or (isinstance(node, ast.Call) and t.dotted(node.func) in ("max", "abs")):
            sides = [node.left, *node.comparators] if isinstance(node, ast.Compare) else [node]
            # `line.owner_id != me` says nothing about line.bags.
            sides = [s for s in sides if not isinstance(s, ast.Attribute) or client.amount(s.attr)]
            fields = {field for side in sides for field in client.read(side)}
            # `amount > 0` still lets the visitor pay 1 cent. Only our own price settles that.
            settles = isinstance(node, ast.Compare) and any(
                isinstance(op, ast.NotEq | ast.NotIn) for op in node.ops
            )
            checked |= fields if settles else {f for f in fields if client.is_quantity(f)}
    return checked


def _own_offer(function: t.Function, client: _Client) -> bool:
    """Does the visitor only put a price on something of their own, such as an advert?"""

    def for_sale(called: str) -> bool:
        kind = next((part for part in called.split(".") if part[:1].isupper()), "")
        return bool(kind) and not _BOUGHT.search(kind) and not _PAYS.search(kind)

    def is_theirs(call: ast.Call) -> bool:
        """seller_id=current_user.id, but not seller_id=request.form["seller"]"""
        return any(
            k.arg
            and _SELLER.match(k.arg)
            and (t.dotted(k.value).startswith("request.user") or not client.sent(k.value))
            and not isinstance(k.value, ast.Constant)
            for k in call.keywords
        )

    # boat = Boat.query.filter_by(id=boat_id, owner_id=current_user.id).first()
    own = {
        name
        for names, value in t.assignments(function)
        for call in ast.walk(value)
        if isinstance(call, ast.Call) and for_sale(t.dotted(call.func)) and is_theirs(call)
        for name in names
    }

    def sent(value: ast.AST) -> set[str]:
        """The amounts from the browser in this value. The offer itself holds one too."""
        names = t.names(value) & {*client.fields, *client.data}
        return set() if names and names <= own else client.read(value)

    offers = False
    for node in t.walk(function):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult) and sent(node):
            return False  # it calculates with the price
        if isinstance(node, ast.Dict) and any(map(sent, filter(None, node.values))):
            return False
        if isinstance(node, ast.Call):
            priced = [k for k in node.keywords if k.arg and sent(k.value)]
            if priced:
                named = all(_OFFERED_PRICE.match(k.arg) for k in priced)
                if not (named and for_sale(t.dotted(node.func)) and is_theirs(node)):
                    return False
                offers = True
        elif isinstance(node, ast.Assign) and sent(node.value):
            for target in node.targets:
                if isinstance(target, ast.Attribute):
                    if t.dotted(target.value) not in own or not _OFFERED_PRICE.match(target.attr):
                        return False
                    offers = True
    return offers


def _is_gift(function: t.Function) -> bool:
    words = [function.name, *(r.url for r in t.routes(function))]
    words += [t.dotted(a.annotation) for a in function.args.args if a.annotation]
    for node in t.walk(function):
        if isinstance(node, ast.keyword) and node.arg == "metadata":
            words += [t.text_of(n) for n in ast.walk(node.value)]
    return any(map(_GIFT.search, words))


def _finding(kind: str, path: str, line: int, label: Label) -> Finding:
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
    return t.finding(rule, path, line, message, guidance, cwe, "A06:2025 Insecure Design", label)


def check(repo: Repo) -> list[Finding]:
    if not any(map(_SHOP.search, repo.files.values())):
        return []
    trees = list(t.trees(repo, _WORDS))
    models, places = _models(trees)
    words = _quantity_words(trees)
    limited = _limited_in_database(trees)
    found: dict[tuple[str, str, int], Label] = {}  # (threat, file, line) -> label
    for path, text, tree in trees:
        # An "amount" in an expense tracker is the user's own, and staff may set prices.
        if not _SHOP.search(text) or _STAFF_FOLDER.search(path):
            continue
        for function in t.functions(tree):
            client = _Client(function, models, places, words)
            if not client.data and not client.fields and "request" not in t.names(function):
                continue
            compared = _compared(function, client)
            stores = bool(_STORES & t.names(function))
            harmless = _is_gift(function) or _own_offer(function, client)
            best: dict[str, tuple[bool, int, Label]] = {}  # threat -> (not in a call, line, ..)
            for value, line, in_call, sure in _sinks(function, words):
                for field in client.read(value) - compared:
                    if client.is_quantity(field):
                        if field in client.limited | limited:
                            continue
                        # A calculator that stores nothing may multiply what it likes.
                        if not _QUANTITY.match(field) and not stores:
                            continue
                        # The fix belongs in the model, if the name alone shows a quantity.
                        if field in client.where and _QUANTITY.match(field):
                            found["t05", *client.where[field]] = Label.DETECT_ONLY
                            continue
                        kind = "t05"
                    elif _GIFT.search(field) or harmless:
                        continue
                    else:
                        kind = "t04"
                    # A price: where it is charged. A quantity: where it is first used.
                    # A form, or a word that we learned from this app, is less certain.
                    sure = (
                        sure and not client.forms and (_QUANTITY.match(field) or field not in words)
                    )
                    sure = sure and not _DASHBOARD.search(path)
                    label = Label.DETECT_ONLY if sure else Label.MANUAL_CHECK
                    rank = (kind == "t04" and not in_call, line, label)
                    best[kind] = min(best.get(kind, rank), rank)
            for kind, (_, line, label) in best.items():
                found[kind, path, line] = label
    return [_finding(*place, label) for place, label in sorted(found.items())]
