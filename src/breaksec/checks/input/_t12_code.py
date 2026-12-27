"""Small text helpers for threat 12: where an expression ends and what a call's arguments are.

They work on a `Source` from the threat 1 reader: `code` has no comments, `bare` has no text
inside strings either, and `pairs` says which bracket closes which.
"""

from __future__ import annotations

import re
from functools import lru_cache

from breaksec.checks.auth._t01_code import Source

LONGEST = 3000  # characters in one expression; keeps a hostile file from taking long
_OPENERS = "([{"
# A line that ends or starts like this goes on in the next one.
_GOES_ON = re.compile(r"(?:[=+\-*/&|?:,.(\[{<>]|\bawait)\s{0,9}$")
_CONTINUES = re.compile(r"\s{0,99}[.?:&|+*)\]]")
_SPACE = re.compile(r"\s*+")
_TEMPLATE = re.compile(r"`(?:[^`\\]|\\.)*+`")
_FILLED_IN = re.compile(r"\$\{([^{}]{0,200})\}")
_KEYWORDS = {"await", "return", "void", "if", "switch", "for", "while", "new", "in", "of"}


@lru_cache(maxsize=2000)
def read(expression: str) -> Source:
    """A piece of code as a Source. `a-${b}` becomes ("" + b), so that b can be seen."""

    def open_up(match: re.Match[str]) -> str:
        return " + ".join(['(""', *_FILLED_IN.findall(match[0])]) + ")"

    return Source(_TEMPLATE.sub(open_up, expression) if "${" in expression else expression)


def expression_end(source: Source, start: int) -> int:
    """Where the expression that starts here ends."""
    bare = source.bare
    position, stop = start, min(start + LONGEST, len(bare))
    while position < stop:
        char = bare[position]
        if char in _OPENERS:
            position = source.pairs.get(position, position) + 1
            continue
        if char in ",;)]}":
            return position
        if char == "\n" and not _GOES_ON.search(bare, max(start, position - 20), position):
            if not _CONTINUES.match(bare, position + 1):
                return position
        position += 1
    return position


def arguments(source: Source, opener: int) -> list[str]:
    """The arguments of the call whose "(" is at `opener`."""
    found = []
    close = source.pairs.get(opener, opener)
    start = _SPACE.match(source.bare, opener + 1).end()
    while start < close and len(found) < 10:
        end = expression_end(source, start)
        found.append(source.code[start:end].strip())
        if source.bare[end : end + 1] != ",":
            break
        start = _SPACE.match(source.bare, end + 1).end()
    return found


def chain_start(source: Source, position: int) -> int:
    """Where `supabase.storage\n.from("x")\n.upload(` begins, given where `upload` is."""
    bare = source.bare
    for _ in range(50):
        end = position
        while end > 0 and bare[end - 1] in " \t\r\n.?!":
            end -= 1
        if "." not in bare[end:position]:
            return position
        while end > 0 and bare[end - 1] in ")]" and end - 1 in source.pairs:
            end = source.pairs[end - 1]
        word = re.search(r"[\w$]{0,60}\Z", bare[max(0, end - 60) : end])[0]
        position = end if word in _KEYWORDS else end - len(word)
    return position


def block_end(source: Source, position: int, limit: int) -> int:
    """The "}" that closes the block around this position, or `limit`."""
    opener = position
    for _ in range(200):
        opener = source.bare.rfind("{", 0, opener)
        if opener < 0:
            break
        if source.pairs.get(opener, 0) > position:
            return min(source.pairs[opener], limit)
    return limit


def calls_around(source: Source, position: int) -> list[str]:
    """The calls that get what is at this position: in a(b.c(x)), x goes into `a` and `b.c`."""
    found = []
    for opener, close in source.pairs.items():
        if opener < position < close and source.bare[opener] == "(":
            found += re.findall(r"[\w$.]{1,80}\Z", source.bare[max(0, opener - 80) : opener])
    return [name for name in found if name not in _KEYWORDS]
