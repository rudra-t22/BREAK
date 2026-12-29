"""Find SQL with values from the code: pool.query("... where id = $1", [req.params.id]).

Used for the routes of Express, Hono and Fastify. The values can be `$1`, `?` or `${...}`.
"""

from __future__ import annotations

import re
from itertools import islice

from breaksec.checks.auth._routes import split
from breaksec.checks.auth._t01_code import Source
from breaksec.checks.auth._t02_database import Query

_SQL = re.compile(r"[\"'`]\s{0,99}(select|update|delete|insert)\s", re.IGNORECASE)
_CALLS = re.compile(r"[\w.]{1,80}(?:<[^<>()]{0,60}>)?\(?\s{0,99}$")  # pool.query( or sql`
_TABLE = re.compile(r"\b(?:from|update|into)\s{1,99}(?:public\.)?\"?(\w{1,80})", re.IGNORECASE)
_VALUE = r"(?:\$(?P<number>\d{1,3})|(?P<mark>\?)|\$\{(?P<code>))"
_EQUALS = re.compile(rf"\b(\w{{1,80}})\"?\s{{0,9}}=\s{{0,9}}{_VALUE}")
_ANY_VALUE = re.compile(_VALUE)
_COLUMNS = re.compile(r"\(([^()]{1,2000})\)\s{0,99}values\s{0,99}\(", re.IGNORECASE)
_SAVED_AS = re.compile(r"\b(?:const|let|var)\s{1,9}(\w{1,60})\s{0,9}=\s{0,9}$")
# After the SQL: `, [id]`, `, args: [id]` or `).get(id)`
_LIST = re.compile(
    r"[\"'`]\s{0,99}(?:,\s{0,99}(?:(?:args|values|params)\s?:\s?)?(?=\[)|\)\s{0,99}\.\s?(?:get|run|all|bind)(?=\())"
)


def _values_later(source: Source, text: re.Match[str], closing: int, end: int) -> list:
    """The values in `db.get("...", id)`, or in `const sql = "..."; pool.query(sql, [id])`."""
    code, start = source.code, text.start()
    if code[closing + 1 : closing + 20].lstrip().startswith(",") and start:
        opener = len(code[:start].rstrip()) - 1
        return split(source, opener)[1:] if source.bare[opener : opener + 1] == "(" else []
    name = _SAVED_AS.search(code, max(0, start - 120), start)
    if not name:
        return []
    call = re.compile(rf"\(\s{{0,99}}{re.escape(name[1])}\s{{0,99}},\s{{0,99}}(?=\[)")
    used = call.search(code, closing, end)
    return split(source, used.end()) if used else []


def sql_queries(source: Source, start: int, end: int) -> list[Query]:
    found = []
    for match in islice(_SQL.finditer(source.code, start, end), 100):
        closing = source.bare.find(source.code[match.start()], match.start() + 1, end)
        text = source.code[match.start() + 1 : min(closing, match.end() + 5000)]
        table = _TABLE.search(text)
        given = _LIST.match(source.code, closing)
        if closing < 0 or not table:
            continue
        values = split(source, given.end()) if given else _values_later(source, match, closing, end)

        def place(value: re.Match[str], text: str = text, values: list = values) -> int | None:
            """Where in the file the value for `$1`, `?` or `${` starts."""
            if value["code"] is not None:
                return match.start() + 1 + value.end()  # noqa: B023  (used right away)
            number = int(value["number"] or text.count("?", 0, value.end()))
            return values[number - 1][0] if 0 < number <= len(values) else None

        condition = re.search(r"\bwhere\b", text, re.IGNORECASE)
        condition = condition.start() if condition else len(text)
        filters, sets = [], []
        for value in _EQUALS.finditer(text):
            at = place(value)
            if at is not None:
                (sets if value.start() < condition else filters).append((value[1], at))
        columns = _COLUMNS.search(text)
        if columns:
            names = re.findall(r"\w+", columns[1])
            places = map(place, _ANY_VALUE.finditer(text, columns.end()))
            sets += [pair for pair in zip(names, places, strict=False) if pair[1] is not None]
        before = _CALLS.search(source.code, max(start, match.start() - 200), match.start())
        begin = before.start() if before else match.start()
        method = match[1].lower()
        writes = method != "select"
        columns = "" if writes else text[match.end() - match.start() - 1 : table.start()]
        found.append(
            Query(begin, table[1], False, writes, filters, [], method, tuple(sets), columns)
        )
    return found
