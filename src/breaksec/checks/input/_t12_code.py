"""Small text helpers for threat 12: where a statement ends, and what a call's arguments are.

All of them work on a `Source` from the threat 1 reader: `code` has no comments, `bare` has no
strings either, and `pairs` says which bracket closes which.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from functools import lru_cache

from breaksec.checks.auth._t01_code import Source

# Limits keep a hostile file from taking long: nothing is followed further than this.
LONGEST = 3000
_OPENERS = "([{"
# A line that ends or starts like this goes on in the next one.
_GOES_ON = re.compile(r"(?:[=+\-*/&|?:,.(\[{<>]|\bawait)\s{0,9}$")
_CONTINUES = re.compile(r"\s{0,99}(?:[.?:&|+*]|\)|\])")
_STRING = re.compile(r""""(?:[^"\\\n]|\\.)*+"|'(?:[^'\\\n]|\\.)*+'|`(?:[^`\\]|\\.)*+`""")
_FILLED_IN = re.compile(r"\$\{([^{}]{0,200})\}")


def statement_end(source: Source, start: int, limit: int = LONGEST) -> int:
    """Where the expression that starts here ends."""
    bare = source.bare
    i, stop = start, min(start + limit, len(bare))
    while i < stop:
        char = bare[i]
        if char in _OPENERS:
            i = source.pairs.get(i, i) + 1
            continue
        if char in ";)]}":
            return i
        if char == "\n" and not _GOES_ON.search(bare, max(start, i - 20), i):
            if not _CONTINUES.match(bare, i + 1):
                return i
        i += 1
    return stop


def arguments(source: Source, opener: int) -> list[tuple[int, int]]:
    """The position of each argument between the bracket at `opener` and its partner."""
    close = source.pairs.get(opener)
    if close is None or close - opener > 4 * LONGEST:
        return []
    bare = source.bare
    parts, start, i = [], opener + 1, opener + 1
    while i < close:
        if bare[i] in _OPENERS:
            i = source.pairs.get(i, i) + 1
            continue
        if bare[i] == ",":
            parts.append((start, i))
            start = i + 1
        i += 1
    parts.append((start, close))
    return [(a, b) for a, b in parts if source.code[a:b].strip()]


def argument_texts(source: Source, opener: int) -> list[str]:
    return [source.code[a:b].strip() for a, b in arguments(source, opener)]


def property_value(source: Source, start: int, end: int, name: str) -> str | None:
    """The value of `name:` in the object between start and end; `name` for a shorthand."""
    found = re.compile(rf"(?<![\w.]){name}\b\s{{0,9}}(:?)").search(source.bare, start, end)
    if not found:
        return None
    if not found[1]:
        return name
    return source.code[found.end() : statement_or_comma(source, found.end(), end)].strip()


def statement_or_comma(source: Source, start: int, end: int) -> int:
    i = start
    while i < end:
        if source.bare[i] in _OPENERS:
            i = source.pairs.get(i, i) + 1
            continue
        if source.bare[i] in ",}":
            return i
        i += 1
    return end


def chain_start(source: Source, dot: int) -> int:
    """Where `supabase.storage\n.from("x")\n.upload(` begins, given the last dot."""
    bare, i = source.bare, dot
    for _ in range(200):
        end = i
        while end > 0 and bare[end - 1] in " \t\r\n":
            end -= 1
        if end and bare[end - 1] in ")]" and end - 1 in source.pairs:
            i = source.pairs[end - 1]
            continue
        word = re.search(r"[\w$?!]{1,60}\Z", bare[max(0, end - 60) : end])
        if not word or word[0] in ("await", "return", "void"):
            return i
        i = end - len(word[0])
        before = bare[max(0, i - 40) : i].rstrip()
        if not before.endswith("."):
            return i
        i = bare.rfind(".", 0, i)
    return i


def without_strings(expression: str) -> str:
    """Only the code of an expression: of a string, just what `${...}` fills in."""

    def keep(match: re.Match[str]) -> str:
        if match[0][0] != "`":
            return '""'
        return '""' + "".join(f" + {inside}" for inside in _FILLED_IN.findall(match[0]))

    return _STRING.sub(keep, expression)


@lru_cache(maxsize=500)
def _braces(source: Source) -> list[tuple[int, int]]:
    pairs = source.pairs.items()
    return sorted((a, b) for a, b in pairs if a < b and source.bare[a] == "{")


def block_end(source: Source, position: int, start: int, limit: int) -> int:
    """The "}" that closes the block around this position, or `limit`."""
    braces = _braces(source)
    # From the nearest "{" backwards; the first one that is still open is the block.
    index = bisect_left(braces, (position, 0))
    for opener, close in reversed(braces[max(0, index - 300) : index]):
        if opener < start:
            break
        if close > position:
            return min(close, limit)
    return limit
