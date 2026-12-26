"""Find the database calls in a piece of code: Supabase, Prisma and Drizzle.

Used by threats 2 and 8. Raw SQL, Mongoose and other libraries are not recognised.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from breaksec.checks.auth._t01_code import Source

# supabase.from("orders").select()...
_SUPABASE = re.compile(r"\.from\(\s*[\"'`](\w{1,80})[\"'`]\s*\)")
# prisma.order.findUnique({...})
_PRISMA = re.compile(
    r"\b(?:\w{0,30}[pP]risma\w{0,30}|db|tx|database)\s*\.\s*(\w{1,80})\s*\.\s*"
    r"(find\w{1,30}|create\w{0,30}|update\w{0,30}|delete\w{0,30}|upsert)\s*(?=\()"
)
# db.update(orders).set({...}).where(eq(orders.id, id)), and db.query.orders.findFirst({...})
_DRIZZLE = re.compile(r"\b(?:db|tx|database)\s*(?=\.\s*(?:select|update|delete|insert)\s*\()")
_DRIZZLE_QUERY = re.compile(r"\b(?:db|tx|database)\.query\.(\w{1,80})\.(find\w{1,30})\s*(?=\()")
_DRIZZLE_TABLE = re.compile(r"\.\s*(?:from|update|delete|insert)\(\s*(\w{1,80})\s*\)")

_METHOD = re.compile(r"\s*\.\s*(\w{1,40})\s*(?:<[^<>()]{0,100}>)?\s*(?=\()")
_WRITES = re.compile(r"insert|update|upsert|delete|create")
_WRITTEN_BY = {"insert", "update", "upsert", "set", "values"}

_EQ = re.compile(r"\beq\(\s*(?:[\"'`](\w{1,80})[\"'`]|\w{1,80}\.(\w{1,80}))\s*,")
_WHERE = re.compile(r"\bwhere\s*:\s*(?=\{)|\.match\(\s*(?=\{)")
# `name: value`, `"name": value` or just `name`
_ENTRY = re.compile(r"(?<=[{,\s])[\"']?(\w{1,80})[\"']?\s*(?::|(?=[,}]))")
_ENTRY_OR_BRACKET = re.compile(rf"[(\[{{]|{_ENTRY.pattern}")
_OBJECT = re.compile(r"\s*(?=\{)")

MAX_CHAIN = 40  # calls in one chain
MAX_QUERY = 10_000  # characters; both limits only matter in hostile files


@dataclass(frozen=True)
class Query:
    start: int
    end: int
    table: str
    writes: bool
    filters: tuple[tuple[str, int], ...]  # (column, where the value starts)
    stored: tuple[int, ...]  # where the values that are written start


def entries(source: Source, start: int, end: int) -> Iterator[tuple[str, int, int]]:
    """(name, where the name starts, where the value starts) for `{ name: value, name }`."""
    for match in _ENTRY.finditer(source.code, start, end + 1):
        short = not match[0].endswith(":")  # { id } means { id: id }
        yield match[1], match.start(1), match.start(1) if short else match.end()


def _prisma_data(source: Source, opener: int) -> Iterator[int]:
    """Where the values of `data:`, `create:` and `update:` start, in `create({ data: ... })`.

    Brackets inside are jumped over, because `create:` deeper down is for another table.
    """
    position, end = opener + 1, source.pairs.get(opener, opener) + 1
    while match := _ENTRY_OR_BRACKET.search(source.bare, position, end):
        position = match.end()
        if not match[1]:
            position = source.pairs.get(match.start(), match.start()) + 1
        elif match[1] in ("data", "create", "update"):
            yield match.end() if match[0].endswith(":") else match.start(1)


def _query(
    source: Source, start: int, table: str, methods: list[tuple[str, int]], stored: list[int]
) -> Query:
    """`methods` holds (name, position of its opening bracket) for each call in the chain."""
    opener = methods[-1][1] if methods else start
    end = min(source.pairs.get(opener, opener), start + MAX_QUERY)
    filters = [(m[1] or m[2], m.end()) for m in _EQ.finditer(source.code, start, end)]
    for match in _WHERE.finditer(source.code, start, end):
        close = source.pairs.get(match.end(), match.end())
        filters += [(name, value) for name, _, value in entries(source, match.end(), close)]
    writes = any(_WRITES.match(name) for name, _ in methods)
    return Query(start, end, table, writes, tuple(filters), tuple(stored))


def _chain(source: Source, position: int) -> list[tuple[str, int]]:
    """The calls in `.select().eq("id", id).single()`."""
    methods = []
    while len(methods) < MAX_CHAIN and (match := _METHOD.match(source.bare, position)):
        methods.append((match[1], match.end()))
        if match.end() not in source.pairs:
            break
        position = source.pairs[match.end()] + 1
    return methods


def _written(methods: list[tuple[str, int]]) -> list[int]:
    """Where the values start in `.insert(value)`, `.update(value)`, `.set(value)`..."""
    return [opener + 1 for name, opener in methods if name in _WRITTEN_BY]


def queries(source: Source, start: int, end: int) -> list[Query]:
    found = []
    for match in _SUPABASE.finditer(source.code, start, end):
        first = source.expression_start(match.start())
        if not source.bare[first : match.start()].rstrip().endswith("storage"):
            methods = _chain(source, match.end())
            found.append(_query(source, first, match[1], methods, _written(methods)))
    for match in _DRIZZLE.finditer(source.bare, start, end):
        methods = _chain(source, match.end())
        last = methods[-1][1] if methods else match.end()
        table = _DRIZZLE_TABLE.search(source.bare, match.end(), source.pairs.get(last, last) + 1)
        if table:
            found.append(_query(source, match.start(), table[1], methods, _written(methods)))
    for pattern in (_PRISMA, _DRIZZLE_QUERY):
        for match in pattern.finditer(source.bare, start, end):
            data = _OBJECT.match(source.bare, match.end() + 1)
            stored = list(_prisma_data(source, data.end())) if data else []
            methods = [(match[2], match.end())]
            found.append(_query(source, match.start(), match[1], methods, stored))
    return sorted(found, key=lambda q: q.start)
