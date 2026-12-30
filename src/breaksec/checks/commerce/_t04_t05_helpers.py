"""Threats 4 and 5 across files: a route hands a price or a quantity to a helper that uses it.

    router.post("/", async (req, res) => res.json(await reserve(req.body.lampId, req.body.count)));
    export async function reserve(lampId, count) { const cost = lamp.price * count; ... }

The Semgrep rules follow a value inside one function. This check follows it one step further: which
of the helper's own names hold what the visitor sent? Then it looks for those names in a price
calculation (threat 5) or in a saved order (threat 4).

It reads names and not types, so it only asks to check, and it says nothing if the route or the
helper compares a number with a low limit or calls something that sounds like a check.

t07_redemptions.py calls it, because reading every function of a big app takes seconds, and that
check reads them all anyway.
"""

from __future__ import annotations

import re
from dataclasses import replace
from itertools import islice

from breaksec.checks.auth._routes import definitions, split
from breaksec.checks.auth._t01_code import Piece, Source, parse
from breaksec.checks.commerce._code import (
    Function,
    helper_texts,
    is_entry,
    request_names,
    root,
    writes,
)
from breaksec.models import Finding, Label, Repo

_CALL = re.compile(r"(?<![\w.$])((?:\w{1,60}\.){0,2}\w{1,60})(\()")
_KEY = re.compile(r"(\w{1,60})(\s?:\s?)?")
_NAME = re.compile(r"\w{1,60}")
# The part of a request that is about money, or that is not a number at all
_MONEY = re.compile(r"(?i)price|cost|cents|total|discount|(?<!f)fee|fare|amount|rate\b")
_OF_MONEY = r"(?i:price|cost|cents|fee|(?:hour|dai|night|week|month)ly_?rate|rate_?per)\w{0,20}"
_ORDER = re.compile(r"(?:order|purchase|payment|booking|reservation|sale|checkout)(?:item|line)?$")
_LIMIT = re.compile(
    r"[<>]=?\s{0,9}(?:[01]\b(?!\.)|[A-Z_.]{0,40}MIN)|\bMath\.(?:max|abs)\(|\.(?:positive|min|includes)\("
    r"|(?i:valid|assert|ensure|clamp|parse\(|schema|positive)"
)
MAX_CALLS = 100  # in one function; only matters in hostile files
MAX_NAMES = 50
MAX_LENGTH = 20_000  # characters of one helper
MAX_HELPERS = 3_000


class Helpers:
    """Looks into the helpers of one repo, and into each of them once per set of names."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self.seen: set[tuple] = set()

    def look(self, function: Function) -> list[Finding]:
        """What goes wrong in the helpers that get a value from this function's request."""
        found: dict[tuple[str, int, str], Finding] = {}
        if is_entry(function) and not function.source.is_client:
            # A limit counts only if it is there on every way to the function.
            texts = helper_texts(self.repo, function)
            unlimited = any(not _LIMIT.search(function.text + text) for _, text in texts)
            self._follow(function, request_names(function), unlimited, found, 0)
        return list(found.values())

    def _follow(self, function: Function, names, unlimited: bool, found, depth: int) -> None:
        """Look into each helper that gets one of these names."""
        source, piece = function.source, function.piece
        for call in islice(_CALL.finditer(source.bare, piece.start, piece.end), MAX_CALLS):
            values = split(source, call.start(2))
            if not any(_mentions(source.code[slice(*value)], names) for value in values):
                continue
            for path, helper in definitions(self.repo, function.path, call[1])[:3]:
                end = min(helper.end, helper.start + MAX_LENGTH)
                helper = replace(helper, end=end)
                inside = Function(path, parse(self.repo.files[path]), helper)
                if is_entry(inside):  # Semgrep judges that by itself
                    continue
                given = _names_inside(source, values, names, inside.source, helper)
                still = unlimited and not _LIMIT.search(inside.text)
                key = (inside.key, frozenset(given), still)
                if not given or key in self.seen or len(self.seen) >= MAX_HELPERS:
                    continue
                self.seen.add(key)
                _judge(inside, given, still, found)
                if depth < 1:
                    self._follow(inside, given, still, found, depth + 1)


def _mentions(text: str, names: set[str]) -> bool:
    return not names.isdisjoint(_NAME.findall(text[:500]))


def _names_inside(
    source: Source, values, names: set[str], helper: Source, piece: Piece
) -> set[str]:
    """The names in the helper that hold what the visitor sent."""
    given: set[str] = set()
    opener = helper.bare.find("(", piece.start, piece.end)
    for (start, end), (at, stop) in zip(values, split(helper, opener), strict=False):
        parameter, value = helper.bare[at:stop], source.code[start:end]
        if value.startswith("{"):  # placeOrder({ items, total: body.total })
            sent = {key for key, text in _parts(source, start) if root(text) in names}
        elif root(value) in names or _wrapped(value) in names:
            sent = None  # all of it
        else:
            continue
        if parameter.startswith("{"):  # function placeOrder({ items, total: sum })
            keys = _parts(helper, at)
            given |= {root(text) for key, text in keys if sent is None or key in sent}
        elif name := _NAME.match(parameter):
            # input.total can only be told from input.userId by its full name.
            given |= {name[0]} if sent is None else {f"{name[0]}.{key}" for key in sent}
    return set(islice(given - {""}, MAX_NAMES))


def _parts(source: Source, brace: int) -> list[tuple[str, str]]:
    """{ items, total: body.total } is [("items", "items"), ("total", "body.total")]."""
    parts = []
    for start, end in split(source, brace):
        if key := _KEY.match(source.code, start, end):
            parts.append((key[1], source.code[key.end() if key[2] else start : end]))
    return parts


def _wrapped(value: str) -> str:
    """`body` for Number(body.count)."""
    inside = re.match(r"(?:Number|parseInt|parseFloat|String)\((\w{1,60})", value)
    return inside[1] if inside else ""


def _judge(function: Function, given: set[str], unlimited: bool, found) -> None:
    source, piece, text = function.source, function.piece, function.text
    one = "|".join(map(re.escape, sorted(given)))
    # Each item of a list: for (const line of lines), lines.map((line) => ...)
    each = re.compile(
        rf"\b(?:const|let)\s(\w{{1,60}}|\{{[^{{}}]{{1,200}}\}})\sof\s(?:{one})\b"
        rf"|(?<![\w.$])(?:{one})\s{{0,99}}\.\s?(?:map|forEach|reduce)\(\s?(?:async\s)?\(?"
        r"(?:\w{1,60}(?:\s?:\s?\w{1,30})?,\s)?(\w{1,60}|\{[^{}]{1,200}\})"
    )
    names = set(given)
    for item in islice(each.finditer(source.bare, piece.start, piece.end), 20):
        names |= set(_NAME.findall(item[1] or item[2]))
    # const { count } = input
    unpacked = re.compile(rf"\bconst\s\{{([^{{}}]{{1,200}})\}}\s?=\s?(?:{one})\s?[;\n]")
    for match in islice(unpacked.finditer(source.bare, piece.start, piece.end), 20):
        names |= set(_NAME.findall(match[1]))
    names = set(sorted(names)[:MAX_NAMES])
    if unlimited:
        any_name = "|".join(map(re.escape, sorted(names)))
        value = rf"(?:Number\()?(?<![\w.$])((?:{any_name})(?:\.\w{{1,60}})?)\b\)?"
        used = re.compile(
            rf"{_OF_MONEY}[!)\]]{{0,3}}\s?\*\s?{value}|{value}\s?\*\s?[\w.$\[(]{{0,60}}?{_OF_MONEY}"
            rf"|\b(?:decrement\s?:\s?|increment\(\s?-\s?){value}"
        )
        for match in islice(used.finditer(source.code, piece.start, piece.end), 5):
            group = next(i for i in (1, 2, 3) if match[i])
            if not _MONEY.search(match[group].rpartition(".")[2].replace("amount", "")):
                _add(function, match.start(group), QUANTITY, found)
    if re.search(r"(?i)donat|\btips?\b", text):
        return
    for write in writes(source, piece.start, piece.end):
        if write.op not in ("insert", "update", "upsert") or not _ORDER.search(write.table):
            continue
        for column, value in write.fields:
            sent = value in names or root(value) in names
            compared = re.search(
                rf"\b{re.escape(value)}\s?[!=]==?|[!=]==?\s?{re.escape(value)}\b", text
            )
            if sent and _MONEY.search(column) and _MONEY.search(value) and not compared:
                at = source.code.find(value, write.start, write.end + 1)
                key = re.compile(rf"\b{re.escape(column)}\b").search(source.code, write.start)
                _add(function, key.start() if key else at, PRICE, found)
                break


PRICE = Finding(
    rule_id="breaksec.t04.price-through-helper",
    path="",
    line=0,
    message=(
        "This saves a price that a route seems to take from the request. Anyone can change a "
        "request before it is sent, so a customer could choose what to pay."
    ),
    guidance=(
        "Look at the routes that call this function. Accept only product ids and quantities from "
        "the browser, and look up the price in your database. You can ignore this if the price "
        "is worked out on the server before it gets here."
    ),
    label=Label.MANUAL_CHECK,
    cwe="CWE-602: Client-Side Enforcement of Server-Side Security",
    owasp="A06:2025 Insecure Design",
)
QUANTITY = Finding(
    rule_id="breaksec.t05.quantity-through-helper",
    path="",
    line=0,
    message=(
        "This number seems to come from a request, through the route that calls this function, and "
        "BREAK sees no lower limit for it. With a quantity of -5, the total goes down, so a "
        "customer can pay less or even get money back."
    ),
    guidance=(
        "Check it here, so that every caller is safe: if (!Number.isInteger(quantity) || "
        "quantity < 1) throw an error. You can ignore this if every route checks it already, or "
        "if the database refuses it: check (quantity > 0)."
    ),
    label=Label.MANUAL_CHECK,
    cwe="CWE-1284: Improper Validation of Specified Quantity in Input",
    owasp="A06:2025 Insecure Design",
)


def _add(function: Function, position: int, finding: Finding, found) -> None:
    line = function.source.line(position)
    found[function.path, line, finding.rule_id] = replace(finding, path=function.path, line=line)
