"""What is around a line of JavaScript: does it always run, and where does an expression end?"""

from __future__ import annotations

import re
from bisect import bisect_left
from functools import lru_cache

from breaksec.checks.auth._t01_code import Source

Span = tuple[int, int]

_LIST_METHOD = re.compile(
    r"(?:\.(?:map|filter|forEach|some|every|find|flatMap|reduce|sort)|\buse[A-Z]\w+|\bsetTimeout)$"
)
_NAMED = re.compile(r"(?:\bfunction\s+(\w+)\s*|\b(\w+)\s*=\s*(?:async\s*)?(?:function\s*)?)$")
MAX_IFS = 400  # in one function; only matters in hostile files
_STOP = re.compile(r"[(\[{}\]);,\n]")


@lru_cache(maxsize=5_000)
def _parents(source: Source) -> dict[int, int]:
    """Each "(" and "{" -> the bracket around it, or -1."""
    parents, stack = {}, []
    for at in sorted(at for at, end in source.pairs.items() if end > at):
        while stack and source.pairs[stack[-1]] < at:
            stack.pop()
        parents[at] = stack[-1] if stack else -1
        stack.append(at)
    return parents


@lru_cache(maxsize=5_000)
def _openers(source: Source) -> list[int]:
    return list(_parents(source))


def before(bare: str, at: int) -> str:
    """The code just before a position, without the spaces at its end."""
    return bare[max(at - 300, 0) : at].rstrip()


@lru_cache(maxsize=20_000)
def _kind(source: Source, opener: int) -> tuple[str, Span | None]:
    """("if", its condition), "branch" (runs sometimes), "function" with a name, or "other"."""
    head = before(source.bare, opener)
    if source.bare[opener] != "{":
        return ("callback" if _LIST_METHOD.search(head) else "other"), None
    if head.endswith("else"):
        return "branch", None
    start = opener - (len(source.bare[max(opener - 300, 0) : opener]) - len(head))
    if head.endswith("=>"):
        start = start - 2 - len(head[:-2]) + len(head[:-2].rstrip())
    typed = re.search(r"\)\s?:[^(){};=]{1,100}$", source.bare[max(start - 200, 0) : start])
    closer = max(start - 200, 0) + typed.start() if typed else start - 1
    first = source.pairs.get(closer, closer) if source.bare[closer : closer + 1] == ")" else None
    if first is None:
        return "other", None
    head = before(source.bare, first)
    if re.search(r"\bif$", head):
        return "if", (first + 1, closer)
    if re.search(r"\b(?:for|while|catch)$", head):
        return "branch", None
    named = _NAMED.search(head)
    # A function with a name only runs if somebody calls it: `return guard`
    name = named and (named[1] or named[2])
    used = name and re.search(rf"\breturn\s+{re.escape(name)}\b", source.bare)
    return ("function" if name and not used else "other"), None


def around(source: Source, at: int, start: int) -> list[tuple[str, Span | None, int]]:
    """(kind, condition, position) of the brackets around a line, from the inside out."""
    openers, parents = _openers(source), _parents(source)
    index = bisect_left(openers, at) - 1
    opener, found = openers[index] if index >= 0 else -1, []
    while opener >= start and len(found) < 50:
        if source.pairs[opener] > at:
            found.append((*_kind(source, opener), opener))
        opener = parents[opener]
    braces = [i for i, block in enumerate(found) if source.bare[block[2]] == "{"]
    if braces and found[braces[-1]][0] == "function":  # the function that we look at itself
        found[braces[-1]] = ("other", None, found[braces[-1]][2])
    return found


def expression_end(source: Source, start: int, limit: int) -> int:
    """Where the expression that starts here ends."""
    bare, at, limit = source.bare, start, min(limit, start + 5000)
    while found := _STOP.search(bare, at, limit):
        at, char = found.start(), found[0]
        if char in "([{":
            if at not in source.pairs:
                return limit
            at = source.pairs[at] + 1
        elif char == "\n":
            last, following = bare[start:at].rstrip()[-1:], bare[at : at + 200].lstrip()[:1]
            if following not in (*".?:&|=+)", "") and last not in (*"=(&|?:+,", ""):
                return at
            at += 1
        else:
            return at
    return limit


def split_on(source: Source, start: int, end: int, operator: str) -> list[Span]:
    """Split `a && (b || c)` at an operator that is not inside brackets."""
    found, begin, at = [], start, start
    pattern = re.compile(rf"[(\[{{]|{re.escape(operator)}")
    while (match := pattern.search(source.bare, at, end)) and len(found) < 50:
        at = match.end()
        if match[0] == operator:
            found.append((begin, match.start()))
            begin = at
        else:
            at = max(source.pairs.get(match.start(), at) + 1, at)
    return [*found, (begin, end)]


@lru_cache(maxsize=5_000)
def ifs(source: Source, start: int, end: int) -> list[tuple[Span, Span, int]]:
    """(the condition, what happens if it is true, where it stands) of each `if`"""
    found = []
    for match in re.finditer(r"\bif\s?(?=\()", source.bare[start:end]):
        opener = start + match.end()
        closer = source.pairs.get(opener)
        if len(found) >= MAX_IFS:
            break
        if closer is None:
            continue
        body = closer + 1
        while source.bare[body : body + 1].isspace():
            body += 1
        stop = source.pairs.get(body, 0) if source.bare[body : body + 1] == "{" else 0
        stop = stop or expression_end(source, body, end)
        found.append(((opener + 1, closer), (body, stop), start + match.start()))
    return found


def own_text(source: Source, body: Span) -> str:
    """The code in these braces, without what stands in an `if` of its own."""
    end = min(body[1], body[0] + 3000)
    text = source.code[body[0] : end]
    for _, inner, at in ifs(source, body[0], end):
        a, b = at - body[0], min(inner[1], end) - body[0]
        text = text[:a] + " " * (b - a) + text[b:]
    return text
