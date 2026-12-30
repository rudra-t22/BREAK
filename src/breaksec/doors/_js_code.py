"""Which braces, functions and `if`s are around a line of JavaScript, and where expressions end."""

from __future__ import annotations

import re
from bisect import bisect_left
from functools import lru_cache
from typing import NamedTuple

from breaksec.checks.auth._t01_code import Source
from breaksec.doors._js_words import LIST_METHOD, METHOD_IS

Span = tuple[int, int]


class Block(NamedTuple):
    """One pair of braces, and what stands before it."""

    start: int
    end: int
    kind: str  # if, function, callback, inner, branch or other
    condition: Span | None = None


@lru_cache(maxsize=5_000)
def braces(source: Source) -> dict[int, int]:
    """Each "{" -> the "{" around it, or -1."""
    parents, stack = {}, []
    for match in re.finditer(r"[{}]", source.bare):
        at = match.start()
        if match[0] == "}":
            if stack and source.pairs.get(stack[-1]) == at:
                stack.pop()
        elif at in source.pairs:
            while stack and source.pairs[stack[-1]] < at:
                stack.pop()
            parents[at] = stack[-1] if stack else -1
            stack.append(at)
    return parents


@lru_cache(maxsize=5_000)
def openers(source: Source) -> list[int]:
    return sorted(braces(source))


def back(bare: str, at: int) -> int:
    """The position after the last character before `at` that is no space."""
    first = max(at - 300, 0)
    return first + len(bare[first:at].rstrip())


@lru_cache(maxsize=20_000)
def block(source: Source, opener: int) -> Block:
    bare, end = source.bare, source.pairs[opener]
    at = back(bare, opener)
    before = bare[max(at - 200, 0) : at]
    if before.endswith(("else", "finally")):
        return Block(opener, end, "branch" if before.endswith("else") else "other")
    if before.endswith("=>"):
        at = back(bare, at - 2)
        if bare[at - 1 : at] == ")":
            at = source.pairs.get(at - 1, at)
        elif typed := re.search(r"\)\s?:[^()]{1,100}$", bare[max(at - 200, 0) : at]):
            at = source.pairs.get(max(at - 200, 0) + typed.start(), at)
        else:
            at -= len(re.search(r"\w*$", bare[max(at - 80, 0) : at])[0])
        return Block(opener, end, function_kind(source, at))
    closer = at - 1 if before.endswith(")") else -1
    if closer < 0 and (typed := re.search(r"\)\s?:\s?[^();{}=]{1,150}$", before)):
        closer = max(at - 200, 0) + typed.start()  # function a(): Promise<User> {
    if closer >= 0 and closer in source.pairs:
        first = source.pairs[closer]
        word = re.search(r"(\w*)\s*(?:<[^<>]{0,60}>)?\s*$", bare[max(first - 100, 0) : first])[1]
        if word == "if":
            return Block(opener, end, "if", (first + 1, closer))
        if word == "switch":
            is_method = METHOD_IS.search(bare, first, closer)
            return Block(opener, end, "other" if is_method else "branch")
        if word in ("for", "while", "catch"):
            return Block(opener, end, "branch")
        named = re.search(r"(?:async\s+)?\bfunction\b\s*\*?\s*(\w*)\s*(?:<[^<>]{0,60}>)?\s*$",
                          bare[max(first - 200, 0) : first])  # fmt: skip
        if named:
            kind = function_kind(source, max(first - 200, 0) + named.start())
            return Block(opener, end, "inner" if named[1] and kind == "function" else kind)
        return Block(opener, end, "function")
    return Block(opener, end, "other")


def function_kind(source: Source, start: int) -> str:
    """Does this function run whenever the code around it runs?"""
    bare = source.bare
    at = back(bare, start)
    if bare[max(at - 5, 0) : at] == "async":
        at = back(bare, at - 5)
    if bare[at - 1 : at] in ("(", ","):
        opener = at - 1
        if bare[opener] == ",":  # find the bracket around it
            for _ in range(20):
                opener = max(bare.rfind(c, max(opener - 500, 0), opener) for c in "(,)}]")
                if opener < 0 or bare[opener] == "(":
                    break
                if bare[opener] != ",":
                    opener = source.pairs.get(opener, opener)
        name = bare[max(opener - 60, 0) : back(bare, opener)] if opener > 0 else ""
        return "callback" if LIST_METHOD.search(name) else "function"
    return "inner" if bare[at - 1 : at] == "=" else "function"


def around(source: Source, at: int, start: int) -> list[Block]:
    """The blocks around a position, from the inside to the outside."""
    found_at, parents = openers(source), braces(source)
    index = bisect_left(found_at, at) - 1
    opener = found_at[index] if index >= 0 else -1
    found = []
    while opener >= start and len(found) < 50:
        if source.pairs[opener] > at:
            found.append(block(source, opener))
        opener = parents[opener]
    if found and found[-1].kind == "inner":  # the function that we look at itself
        found[-1] = found[-1]._replace(kind="function")
    return found


def expression_end(source: Source, start: int, limit: int) -> int:
    """Where the expression that starts here ends."""
    bare, at, limit = source.bare, start, min(limit, start + 5000)
    while at < limit:
        found = re.compile(r"[(\[{}\]);,\n]").search(bare, at, limit)
        if not found:
            return limit
        at, char = found.start(), found[0]
        if char in "([{":
            at = source.pairs.get(at, at) + 1
        elif char == "\n":
            before, after = bare[start:at].rstrip()[-1:], bare[at : at + 200].lstrip()[:1]
            if after not in (*".?:&|=+)", "") and before not in (*"=(&|?:+,", ""):
                return at
            at += 1
        else:
            return at
    return limit


def parts(source: Source, start: int, end: int, operator: str) -> list[Span]:
    """Split `a && (b || c)` at an operator that is not inside brackets."""
    found, begin, at = [], start, start
    pattern = re.compile(rf"[(\[{{]|{re.escape(operator)}")
    while match := pattern.search(source.bare, at, end):
        at = match.end()
        if match[0] == operator:
            found.append((begin, match.start()))
            begin = at
        else:
            at = max(source.pairs.get(match.start(), at) + 1, at)
        if len(found) > 50:
            break
    return [*found, (begin, end)]
