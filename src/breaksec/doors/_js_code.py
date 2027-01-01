"""What is around a line of JavaScript: does it always run, and where does an expression end?"""

from __future__ import annotations

import re
from bisect import bisect_left
from functools import lru_cache
from itertools import islice

from breaksec.checks.auth._t01_access import if_end
from breaksec.checks.auth._t01_code import Source

Span = tuple[int, int]

_LIST_METHOD = re.compile(
    r"(?:\.(?:map|filter|forEach|some|every|find|flatMap|reduce|sort)|\buse[A-Z]\w+|\bsetTimeout)$"
)
_NAMED = re.compile(r"(?:\bfunction\s+(\w+)\s*|\b(\w+)\s*=\s*(?:async\s*)?(?:function\s*)?)$")
MAX_RETURNS = 200  # in one function
MAX_IFS = 400  # in one function; only matters in hostile files
_STOP = re.compile(r"[(\[{}\]);,\n`]")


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
    if re.search(r"\b(?:for|while|catch|switch)$", head):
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
        elif char == "`":  # a text in backticks can go over several lines
            at = bare.find("`", at + 1, limit) + 1
            if not at:
                return limit
        elif char == "\n":
            done, following = bare[start:at].rstrip(), bare[at : at + 200].lstrip()[:1]
            more = not done or done.endswith((*"=(&|?:+,", "=>"))
            if following not in (*".?:&|=+)", "") and not more:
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


def own_text(source: Source, body: Span, strings: bool = True) -> str:
    """The code in these braces, without what stands in an `if` of its own."""
    end = min(body[1], body[0] + 3000)
    text = (source.code if strings else source.bare)[body[0] : end]
    for _, inner, at in ifs(source, body[0], end):
        a, b = at - body[0], min(inner[1], end) - body[0]
        text = text[:a] + " " * (b - a) + text[b:]
    return text


# After `else`, and before the statement that depends on it
_ELSE = re.compile(r"[\s;]*else\b\s*")


def elses(source: Source, start: int, end: int) -> list[tuple[Span, Span, Span]]:
    """(the condition, what happens if it is true, what happens otherwise) of each if/else."""
    found = []
    for condition, body, _ in ifs(source, start, end):
        after = body[1] + (source.bare[body[1] : body[1] + 1] == "}")
        if other := _ELSE.match(source.bare, after):
            found.append((condition, body, (other.end(), if_end(source, other.end()))))
    return found


def _goes_on_here(source: Source, newline: int) -> bool:
    """Is the line break at this position in the middle of an expression?"""
    last = before(source.bare, newline)[-1:]
    following = source.bare[newline : newline + 80].lstrip()[:1]
    return following in tuple("&|?:.+") or last in tuple("&|?:+=(,")


def choices(source: Source, at: int, start: int) -> list[tuple[Span, bool]]:
    """What `&&`, `||`, `??` and `? :` ask before the code at `at` runs: [(condition, wanted)].

    Read backwards from `at` to the start of its statement.
    """
    bare, found, opened = source.bare, [], []
    colons, skipping, place = 0, False, at - 1
    while place >= max(start, at - 600):
        char, pair = bare[place], bare[place - 1 : place + 1]
        if char in ")]}":
            opener = source.pairs.get(place)
            if char == "}" or opener is None:
                break
            place = opener
        elif char in "([":
            skipping, colons = False, 0
        elif char in ";{" or pair == "=>" or char == "\n" and not _goes_on_here(source, place):
            break
        elif char == ",":
            skipping = True  # the arguments before this one don't decide
        elif skipping:
            pass
        elif pair in ("&&", "||", "??"):
            found.append((place - 1, pair == "&&"))
            place -= 1
        elif char == ":":
            colons += 1
        elif char == "?" and bare[place + 1 : place + 2] != ".":
            found.append((place, colons == 0))
            colons = max(colons - 1, 0)
        place -= 1
    opened = max(place + 1, 0)
    return [((_operand(source, opened, end), end), want) for end, want in found]


def _operand(source: Source, start: int, end: int) -> int:
    """Where the condition that ends at `end` starts."""
    at, begin = start, start
    while found := _OPERAND_EDGE.search(source.bare, at, end):
        at = found.end()
        closer = source.pairs.get(found.start(), 0) if found[0] in ("(", "[") else 0
        if found.start() < closer < end:
            at = closer + 1
        else:
            begin = at
    return begin


_OPERAND_EDGE = re.compile(r"[(\[,]|\breturn\b|(?<![=!<>])=(?![=>])")


def trimmed(source: Source, start: int, end: int) -> tuple[int, int]:
    """Without the spaces around it, and without brackets around all of it."""
    bare = source.bare
    while True:
        while start < end and bare[start].isspace():
            start += 1
        while end > start and (bare[end - 1].isspace() or bare[end - 1] == ";"):
            end -= 1
        if bare[start : start + 1] == "(" and source.pairs.get(start) == end - 1:
            start, end = start + 1, end - 1
        else:
            return start, end


def returned(source: Source, start: int, end: int) -> list[tuple[int, int]]:
    """What a function gives back: after its `=>`, or after each `return`.

    Nothing if there are too many: what was not read must not look harmless.
    """
    bare = source.bare
    arrow = re.compile(
        r"\s*(?:export\s+)?(?:default\s+)?(?:const\s+\w+\s*=\s*)?(?:async\s*)?(?:<[^<>()]*>\s*)?"
        r"(?:\w+|(\())"
    ).match(bare, start, end)
    after = None
    if arrow:
        at = source.pairs.get(arrow.start(1), arrow.end()) + 1 if arrow[1] else arrow.end()
        after = re.compile(r"\s*(?::[^=;{}]{1,80})?=>\s*").match(bare, at, end)
    if after and bare[after.end() : after.end() + 1] != "{":
        return [(after.end(), expression_end(source, after.end(), end))]
    brace = bare.find("{", after.end() if after else _after_parameters(source, start, end), end)
    closer = source.pairs.get(brace, brace)
    found = [
        (match.end(), expression_end(source, match.end(), closer))
        for match in islice(
            re.compile(r"\breturn\b").finditer(bare, brace, closer), MAX_RETURNS + 1
        )
    ]
    return found if brace >= 0 and len(found) <= MAX_RETURNS else []


def _after_parameters(source: Source, start: int, end: int) -> int:
    opener = source.bare.find("(", start, end)
    return source.pairs.get(opener, start) if opener >= 0 else start


def block_around(source: Source, at: int) -> tuple[int, int]:
    """The innermost { } around a position, or the whole file."""
    opener = at
    while (opener := source.bare.rfind("{", 0, opener)) >= 0:
        if source.pairs.get(opener, 0) > at:
            return opener, source.pairs[opener]
    return 0, len(source.bare)


_LEAVES = re.compile(
    r"(?:^|[{;}\n])\s*(?:return|throw|(?:permanentRedirect|redirect|notFound)\s?\()"
)
_ONLY_INSIDE = re.compile(r"=>|\b(?:function|for|while|catch|switch)\b")


def always_leaves(source: Source, body: Span) -> bool:
    """Does this part of an `if` leave the function, whatever happens in it?"""
    text = own_text(source, body, strings=False)
    found = _LEAVES.search(text)
    return bool(found) and not _ONLY_INSIDE.search(text[: found.end()])
