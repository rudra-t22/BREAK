"""Find the database calls in a piece of code: Supabase, Prisma, Drizzle and Model.create().

Used by threats 2 and 8. Raw SQL is in _t02_sql.py. Other libraries are not
recognised.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from breaksec.checks.auth._t01_code import Source

# supabase.from("orders"), (await createClient()).from("orders")
_SUPABASE = re.compile(
    r"(?:\(\s{0,9}await\s+\w{1,80}\([^()]{0,50}\)\s{0,9}\)|\b[\w.]{1,80}(?:\([^()]{0,50}\))?)?"
    r"\s{0,50}\.from\(\s*[\"'`](\w{1,80})[\"'`]\s*\)"
)
# prisma.order.findUnique(...), and Drizzle's db.query.orders.findFirst(...)
_PRISMA = re.compile(
    r"\b(?:\w{0,30}[pP]risma\w{0,30}|db|tx|database)(?:\.query)?\s*\.\s*(\w{1,80})"
    r"(?=\s*\.\s*(?:find|create|update|delete|upsert)\w{0,30}\s*\()"
)
# Drizzle: db.update(orders).set({...}).where(eq(orders.id, id))
_DRIZZLE = re.compile(r"\b(?:db|tx|database)(?=\s*\.\s*(?:select|update|delete|insert)\s*\()")
_DRIZZLE_TABLE = re.compile(r"\.\s*(?:from|update|delete|insert)\(\s*(\w{1,80})\s*\)")
_MODEL = re.compile(r"\b([A-Z]\w{0,80})(?=\.create\()")  # Mongoose: User.create(...)

_METHOD = re.compile(r"\s*+\.\s*+(\w{1,40})\s*+(?:<[^<>()]{0,100}>)?\s*+(?=\()")
_WRITES = re.compile(r"insert|update|upsert|delete|create")
_STORES = {"insert", "update", "upsert", "set", "values", "create"}

_EQ = re.compile(r"\beq\(\s*(?:[\"'`](\w{1,80})[\"'`]|\w{1,80}\.(\w{1,80}))\s*,")
_WHERE = re.compile(r"\bwhere\s*:\s*(?=\{)|\.match\(\s*(?=\{)")
# `name: value`, `"name": value` or just `name`
_ENTRY = re.compile(r"(?<=[{,\s])[\"']?(\w{1,80})[\"']?\s*(?::|(?=[,}]))")

# Anyone may read these. Changing them still needs an owner.
# But order_items or user_settings belong to somebody, although they end like a public table.
PUBLIC = re.compile(
    r"(?i)^(?!(?:user|account|customer|order|cart|invoice|payment|purchase)_)(?:\w*_)?(?:blog|post|article|product|item|variant|categor|tag|comment|review|rating|page"
    r"|event|course|lesson|recipe|movie|book(?!ing)|listing|propert|faq|plan|pric|menu|store|shop|venue"
    r"|restaurant|service|image|photo|video|song|album|game|quiz|question|answer|job|countr|cit"
    r"|template|feature|testimonial|setting|public)\w{0,6}$"
)

MAX_CHAIN = 40  # calls in one chain; only matters in hostile files


class Query(NamedTuple):
    start: int
    table: str
    supabase: bool
    writes: bool
    filters: list[tuple[str, int]]  # (column, where the value starts)
    stored: list[int]  # where the values that are written start
    method: str  # the first call: select, insert, update...
    sets: tuple[tuple[str, int], ...] = ()  # in raw SQL: (column, where its new value starts)


def entries(source: Source, opener: int) -> Iterator[tuple[str, int, int]]:
    """(name, where the name starts, where the value starts) for `{ name: value, name }`."""
    end = source.pairs.get(opener, opener) + 1
    for match in _ENTRY.finditer(source.code, opener, end):
        short = not match[0].endswith(":")  # { id } means { id: id }
        yield match[1], match.start(1), match.start(1) if short else match.end()


def _chain(source: Source, position: int) -> list[tuple[str, int]]:
    """(name, position of the bracket) for the calls in `.select().eq("id", id).single()`."""
    methods = []
    while len(methods) < MAX_CHAIN and (match := _METHOD.match(source.bare, position)):
        methods.append((match[1], match.end()))
        position = source.pairs.get(match.end(), len(source.bare)) + 1
    return methods


def queries(source: Source, start: int, end: int) -> list[Query]:
    found = []
    for pattern in (_SUPABASE, _PRISMA, _DRIZZLE, _MODEL):
        for match in pattern.finditer(source.code, start, end):
            methods = _chain(source, match.end())
            table = match if pattern.groups else _DRIZZLE_TABLE.match(source.bare, match.end())
            if pattern is _DRIZZLE and not table:  # db.select().from(orders)
                table = _DRIZZLE_TABLE.search(source.bare, match.end(), match.end() + 1000)
            if not methods or not table or "storage" in match[0]:
                continue
            name, opener = methods[-1]
            last = source.pairs.get(opener, opener)
            filters = [
                (m[1] or m[2], m.end()) for m in _EQ.finditer(source.code, match.end(), last)
            ]
            for where in _WHERE.finditer(source.code, match.end(), last):
                filters += [(column, at) for column, _, at in entries(source, where.end())]
            if pattern is _PRISMA:
                keys = ("create", "update") if name == "upsert" else ("data",)
                stored = [at for key, _, at in entries(source, opener) if key in keys]
            else:
                stored = [at + 1 for method, at in methods if method in _STORES]
            writes = any(_WRITES.match(method) for method, _ in methods)
            begin = match.start() + len(match[0]) - len(match[0].lstrip())
            supabase = pattern is _SUPABASE
            first = methods[0][0]
            found.append(Query(begin, table[1], supabase, writes, filters, stored, first))
    return sorted(found, key=lambda q: q.start)
