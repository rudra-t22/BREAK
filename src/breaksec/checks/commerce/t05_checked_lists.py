"""Threat 5: a list whose quantities were all checked before they are used.

The Semgrep rule follows one value and often loses a check of a whole list, because the check
gives the item another name than the calculation:

    if (items.some((i) => i.quantity < 1)) return ...
    const total = items.reduce((sum, item) => sum + price(item) * item.quantity, 0);

This check looks for such a check of a list, sees whether a bad quantity really ends the function,
and hands over a mark (see _harmless.py) for that quantity in the code after it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice
from typing import NamedTuple

from breaksec.checks._harmless import harmless
from breaksec.checks.auth._t01_code import Source, is_code, parse
from breaksec.doors._js_code import (
    block_around,
    expression_end,
    ifs,
    own_text,
    returned,
    split_on,
    trimmed,
)
from breaksec.models import Finding, Repo

MAX_MATCHES = 200  # of each kind in one file

_LIST = r"(?:Object\.values\(\s?)?(?<![\w$.])(?P<list>[A-Za-z_$][\w$]*(?:\.[\w$]+)*)\)?\s*"
_ASKED = re.compile(_LIST + r"\??\.\s*(?P<how>some|every|find|findIndex|filter)(?P<opener>\()")
_LOOP = re.compile(rf"\bfor\s*\(\s*(?:const|let)\s+(?P<item>[^()=;]{{1,100}}?)\s+of\s+{_LIST}\)\s*")
_ITEM = re.compile(r"\s*(?:async\s*)?\(?\s*(\{[^{}]{1,200}\}|[\w$]+)")
_KEPT = re.compile(r"\b(?:const|let)\s+([\w$]+)\s*(?::[^=;]{1,60})?=\s*(?:\(\s*)?$")
_ENDS = re.compile(r"(?:^|[{;}\n])\s*(?:return|throw|(?:permanentRedirect|redirect|notFound)\s?\()")
_ONLY_INSIDE = re.compile(r"=>|\b(?:function|for|while|catch|switch)\b")
_VALUE = r"(?:(?:Number|parseInt)\(\s?)?([\w$.\[\]]+?)(?:,\s?10)?\)?"
_LOW = r"(?:[\w.]*(?:\b|_)(?:min|MIN)\w*)"
# A test that is true for every quantity that is too low...
_TOO_LOW = re.compile(rf"{_VALUE}\s*(?:<\s*(?:1|{_LOW})|<=\s*(?:0|{_LOW}))")
# ...and one that is false for all of them
_ENOUGH = re.compile(rf"{_VALUE}\s*(?:>\s*0|>=\s*(?:1|{_LOW}))")


class _Checked(NamedTuple):
    """From `start` to `end`, this field of every item of this list is high enough."""

    list: str
    field: str  # "" if the item itself is the number
    start: int
    end: int


def check(repo: Repo) -> list[Finding]:
    found = []
    for path, text in repo.files.items():
        if not is_code(path) or not re.search(r"[<>]=?\s*(?:[01]\b|\w*min)", text, re.I):
            continue
        source, shift = parse(text), len(text) - len(text.removeprefix("\ufeff"))
        spans = {span for one in _checked_lists(source) for span in _uses(source, one)}
        found += [
            harmless("t05.unchecked-quantity", path, start + shift, end + shift)
            for start, end in sorted(spans)
        ]
    return found


def _checked_lists(source: Source) -> Iterator[_Checked]:
    """Every list in this file whose quantities are all checked, and where that is known."""
    bare, size = source.bare, len(source.bare)
    for match in islice(_ASKED.finditer(bare), MAX_MATCHES):
        opener = match.start("opener")
        closer, how = source.pairs.get(opener), match["how"]
        answers = returned(source, opener + 1, closer) if closer else []
        if len(answers) != 1:
            continue
        refuses = how in ("some", "find", "findIndex")
        for name in _limited(source, answers[0], refuses):
            field = _field(name, source.bare[opener + 1 : closer])
            if field is None:
                continue
            if how == "filter":  # const wanted = items.filter((i) => i.quantity > 0)
                start = _statement_start(source, match.start())
                kept = _KEPT.search(re.sub(r"\([^()]*$", "", bare[start : match.start()]))
                if kept and not bare[closer + 1 : closer + 40].lstrip().startswith((".", "?", "|")):
                    yield _Checked(kept[1], field, closer, block_around(source, closer)[1])
            elif how != "findIndex":
                asked = (match.start(), closer + 1)
                for after in _stops(source, asked, refuses, size):
                    yield _Checked(match["list"], field, *after)
    for match in islice(_LOOP.finditer(bare), MAX_MATCHES):
        opener, closer = match.end(), source.pairs.get(match.end())
        if bare[opener : opener + 1] != "{" or not closer:
            continue
        for condition, body, at in ifs(source, opener, closer):
            if block_around(source, at)[0] != opener or not _ends(source, body):
                continue
            if re.search(r"\bcontinue\b", bare[opener:at]):
                continue  # not every item comes this far
            for name in _limited(source, condition, True):
                field = _field(name, match["item"])
                if field is not None:
                    yield _Checked(match["list"], field, closer, block_around(source, opener)[1])


def _stops(
    source: Source, asked: tuple[int, int], refuses: bool, size: int
) -> Iterator[tuple[int, int]]:
    """Where the code is that runs only if this check of a list went well."""
    names = [asked]
    kept = _KEPT.search(source.bare, _statement_start(source, asked[0]), asked[0])
    begin = _statement_start(source, asked[0])
    if not kept and (
        found := re.search(r"\b(?:const|let)\s+([\w$]+)\s*=", source.bare[begin : asked[0]])
    ):
        # const fine = Array.isArray(items) && items.every(...)
        whole = (begin + found.end(), expression_end(source, begin + found.end(), size))
        operator = "||" if refuses else "&&"
        parts = [trimmed(source, *part) for part in split_on(source, *whole, operator)]
        kept = found if asked in parts else None
    block = block_around(source, asked[0])
    for condition, body, at in ifs(source, block[0], block[1]):
        if block_around(source, at) != block or not _ends(source, body):
            continue
        for part in split_on(source, *condition, "||"):
            start, end = trimmed(source, *part)
            negated = source.bare[start] == "!" and source.bare[start + 1 : start + 2] != "!"
            inner = trimmed(source, start + negated, end)
            same = inner in names and at < asked[0]
            if kept and at > asked[1]:
                same = same or source.bare[slice(*inner)] == kept[1]
            if not same and negated:  # if (!(Array.isArray(items) && items.every(...)))
                same = asked in [trimmed(source, *p) for p in split_on(source, *inner, "&&")]
            if same and negated != refuses:
                yield body[1], block[1]


def _limited(source: Source, test: tuple[int, int], refuses: bool) -> Iterator[str]:
    """The values that this test compares with a low limit, whatever else it looks at."""
    for part in split_on(source, *test, "||" if refuses else "&&"):
        start, end = trimmed(source, *part)
        text = source.bare[start:end]
        if match := (_TOO_LOW if refuses else _ENOUGH).fullmatch(text):
            yield match[1]
        elif text.startswith("!("):  # !(i.quantity >= 1 && i.quantity <= 20)
            yield from _limited(source, trimmed(source, start + 1, end), not refuses)
        elif (start, end) != part and len(
            split_on(source, start, end, "||" if refuses else "&&")
        ) > 1:
            yield from _limited(source, (start, end), refuses)


def _field(name: str, parameters: str) -> str | None:
    """i.quantity, for the item i -> "quantity"; n, for the item n -> ""."""
    item = _ITEM.match(parameters)
    if not item:
        return None
    if item[1].startswith("{"):  # ({ id, quantity }) => quantity < 1
        names = [part.split("=")[0].strip() for part in item[1].strip("{} ").split(",")]
        return name if name in names else None
    first, _, rest = name.partition(".")
    return rest if first == item[1] else None


def _ends(source: Source, body: tuple[int, int]) -> bool:
    """Does this part of an `if` always leave the function?"""
    text = own_text(source, body, strings=False)
    found = _ENDS.search(text)
    return bool(found) and not _ONLY_INSIDE.search(text[: found.end()])


def _statement_start(source: Source, at: int) -> int:
    """Roughly where the statement around this position starts."""
    return max(source.bare.rfind(char, 0, at) for char in ";{}") + 1


def _uses(source: Source, checked: _Checked) -> Iterator[tuple[int, int]]:
    """Where the checked quantities are used: item.quantity, in a loop over the same list."""
    bare, (name, field, start, end) = source.bare, checked
    changed = re.compile(
        rf"(?<![\w$.]){re.escape(name)}\s*(?:=(?![=>])|\.(?:push|unshift|splice|fill)\()"
        rf"|\.{re.escape(field)}\s*[-+*/]?=(?![=>])"
        if field
        else rf"(?<![\w$.]){re.escape(name)}\s*=(?![=>])"
    )
    if again := changed.search(bare, start, end):
        end = again.start()
    dotted = rf"\s*[!?]*\.{re.escape(field)}(?![\w$])" if field else r"(?![\w$.(\[])"
    listed = re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])")
    for use in islice(listed.finditer(bare, start, end), MAX_MATCHES):
        if bare[use.end() : use.end() + 1] == "[":  # selection[pack.id]
            closer = source.pairs.get(use.end(), use.end()) + 1
            if found := re.compile(dotted).match(bare, closer, end):
                yield from _with_number(bare, use.start(), found.end())
            continue
        place = _items(source, use.start(), use.end(), end)
        if not place:
            continue
        item, first, last = place
        if item.startswith("{"):  # ({ id, quantity }) => price(id) * quantity
            names = [part.strip() for part in item.strip("{} ").split(",")]
            if field not in names:
                continue
            value = re.compile(rf"(?<![\w$.]){re.escape(field)}(?![\w$]|\s*:)")
        else:
            value = re.compile(rf"(?<![\w$.]){re.escape(item)}{dotted}")
        for found in islice(value.finditer(bare, first, last), MAX_MATCHES):
            yield from _with_number(bare, found.start(), found.end())


def _items(source: Source, start: int, after: int, end: int) -> tuple[str, int, int] | None:
    """(the name of one item, where that name is known) for a use of the list."""
    bare = source.bare
    loop = re.search(
        r"\bfor\s*\(\s*(?:const|let)\s+([^()=;]{1,100}?)\s+of\s+$",
        bare[max(start - 200, 0) : start],
    )
    if loop and bare[after : after + 1] == ")":
        body = after + 1
        while bare[body : body + 1].isspace():
            body += 1
        last = source.pairs.get(body) or expression_end(source, body, end)
        return loop[1].strip(), body, last
    call = re.compile(r"\s*\??\.\s*(map|flatMap|forEach|reduce|find)(\()").match(bare, after)
    closer = source.pairs.get(call.start(2)) if call else None
    if not call or not closer:
        return None
    if call[1] == "find":  # const item = items.find((i) => i.id === product.id)
        kept = _KEPT.search(bare, _statement_start(source, start), start)
        return (kept[1], closer, block_around(source, start)[1]) if kept else None
    inside = call.end()
    if call[1] == "reduce":  # (sum, item) => ...
        sum_name = re.compile(r"\s*\(\s*[\w$]+\s*(?::[^,()]{1,40})?,\s*").match(bare, inside)
        if not sum_name:
            return None
        inside = sum_name.end()
    item = _ITEM.match(bare, inside)
    return (item[1], item.end(), closer) if item else None


def _with_number(bare: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """The value, and Number(value) if that is what stands there."""
    yield start, end
    for made in ("Number(", "parseInt("):
        if bare.endswith(made, 0, start) and bare[end : end + 1] == ")":
            yield start - len(made), end + 1
