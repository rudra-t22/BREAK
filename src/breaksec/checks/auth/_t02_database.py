"""Find the database calls in a piece of code: Supabase, Prisma, Drizzle, Mongoose, Firestore.

Used by threats 2 and 8. Raw SQL is in _t02_sql.py. Other libraries are not
recognised.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from breaksec.checks.auth import _firestore
from breaksec.checks.auth._routes import split
from breaksec.checks.auth._t01_code import Source, imported_file, parse
from breaksec.models import Repo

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
# Mongoose: User.findById(id). MongoDB itself: db.collection("users").findOne({ _id })
_MODEL = re.compile(
    r"(?:\b([A-Z]\w{0,80})|\.collection\(\s{0,9}[\"'`](\w{1,80})[\"'`]\s{0,9}\))"
    r"(?=\s{0,50}\.\s?(?:create|find(?:One|ById|ByPk)?(?:And(?:Update|Delete|Replace|Remove))?"
    r"|(?:update|delete|replace|insert)(?:One|Many))\()"
)
_VALUE = re.compile(r"[\w\s.$?!(]{0,80}")
_NO_ID = re.compile(r"(?i)(?:code|email|token|slug|name|phone|key|date)$")
_SET = re.compile(r"\{\s{0,99}\$set\s?:\s?")

_METHOD = re.compile(r"\s*+\.\s*+(\w{1,40})\s*+(?:<[^<>()]{0,100}>)?\s*+(?=\()")
_WRITES = re.compile(r"insert|update|upsert|delete|create|replace|find\w{3,4}And")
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
_SKIPS_RLS = re.compile(r"(?i)service_?(?:role|key)|supabase_?admin|admin_?client|SUPABASE_SECRET")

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
    columns: str = ""  # what is read, if the code says so in a text: "name, avatar"
    in_helper: bool = False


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


def _in_model(source: Source, name: str, opener: int) -> tuple[list, list[int]]:
    """(filters, where the stored values start) for Order.updateOne({ _id: id }, { $set: data })."""
    parts = split(source, opener)
    if not parts or name.startswith(("create", "insert")):
        return [], []
    is_id = name.startswith(("findById", "findByPk"))
    filters = [("id", parts[0][0])] if is_id else []
    if source.code[parts[0][0]] == "{":
        filters += [(column, at) for column, _, at in entries(source, parts[0][0])]
    if len(parts) < 2 or not re.search(r"[uU]pdate|[rR]eplace", name):
        return filters, []
    inside = _SET.match(source.code, parts[1][0])
    return filters, [inside.end() if inside else parts[1][0]]


def _document_id(source: Source, collection: str, at: int) -> tuple[str, int]:
    """doc(req.params.id) picks by id, but doc(code) or doc(email) by something else."""
    words = re.findall(r"\w+", _VALUE.match(source.code, at)[0])
    other = words and _NO_ID.search(words[-1])
    return (words[-1] if other else f"{collection}Id"), at


def _in_firestore(source: Source, start: int, end: int) -> Iterator[Query]:
    """Only firebase-admin's style. In the browser, the rules file decides (threats 1 and 14)."""
    for call in _firestore.calls(source, start, end):
        if call.in_chain:
            filters = [_document_id(source, *place) for place in call.reference.ids]
            writes = call.command != "select"
            stored = [call.data] if writes and call.data else []
            yield Query(call.start, call.table, False, writes, filters, stored, call.command)


_COLUMNS = re.compile(r"\s{0,99}[\"'`]([^\"'`]{1,500})[\"'`]")


def queries(source: Source, start: int, end: int) -> list[Query]:
    found = list(_in_firestore(source, start, end))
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
            if pattern is _MODEL:
                by_object, updated = _in_model(source, *methods[0])
                filters, stored = filters + by_object, stored + updated
            writes = any(_WRITES.match(method) for method, _ in methods)
            begin = match.start() + len(match[0]) - len(match[0].lstrip())
            supabase = pattern is _SUPABASE
            first, name = methods[0][0], table[1] or table[2]
            selects = (_COLUMNS.match(source.code, at + 1) for m, at in methods if m == "select")
            columns = next((m[1] for m in selects if m), "")
            if pattern is _MODEL:  # Mongoose: select("name avatar")
                columns = ",".join(columns.split())
            query = Query(begin, name, supabase, writes, filters, stored, first, (), columns)
            found.append(query)
    return sorted(found, key=lambda q: q.start)


def _skips_rls(repo: Repo, path: str, source: Source) -> bool:
    """Does this file, or one it imports, use Supabase's secret key, which ignores RLS?"""
    origins = {origin for _, origin in source.imports.values()}
    files = [path, *(imported_file(repo, path, origin) for origin in origins)]
    return any(file and _SKIPS_RLS.search(parse(repo.files[file]).code) for file in files)
