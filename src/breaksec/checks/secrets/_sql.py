"""Cut SQL text into statements, without running or fully understanding it.

A search for "create table" would also find it in comments and strings. So this reads the
text once from start to end and knows which part it is in.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple


class Token(NamedTuple):
    """One word or symbol. The first character of the text says what it is:

    "  a quoted name    '  a string    $  a $$ body $$    anything else: as written.
    Unquoted words are in lower case, because Postgres reads USERS and users as one name.
    """

    text: str
    line: int


class Unclosed(NamedTuple):
    """A quote, comment or block of data that never ends, so the rest of the file is unreadable."""

    line: int


_NEXT = re.compile(
    r"""(?P<skip>\s+|--[^\n]*|\\[^\n]*)   # space, a comment, a command for the psql program
      | (?P<comment>/\*)
      | (?P<quote>[eE]?'|")
      | (?P<dollar>\$(?:[^\W\d]\w*)?\$)   # $$ or $name$
      | (?P<word>\w[\w$]*)
      | (?P<symbol>.)""",
    re.VERBOSE | re.DOTALL,
)
# Everything up to the closing quote. A doubled quote ('it''s') does not close it.
# The + after * means "never go back", so a hostile file cannot make this slow.
_QUOTED = {
    "'": re.compile(r"((?:[^']|'')*+)'"),
    "e'": re.compile(r"((?:[^'\\]|\\.|'')*+)'", re.DOTALL),  # E'it\'s'
    '"': re.compile(r'((?:[^"]|"")*+)"'),
}
_COMMENT_EDGE = re.compile(r"/\*|\*/")


def _comment_end(text: str, pos: int) -> int:
    """Where the comment ends, or -1. Postgres allows a comment inside a comment."""
    depth = 0
    for edge in _COMMENT_EDGE.finditer(text, pos):
        depth += 1 if edge[0] == "/*" else -1
        if depth == 0:
            return edge.end()
    return -1


def statements(text: str, line: int = 1) -> Iterator[list[Token] | Unclosed]:
    """Split SQL into statements. `line` is the line number that the text starts on."""
    pos = 0
    current: list[Token] = []
    while pos < len(text):
        match = _NEXT.match(text, pos)
        assert match  # noqa: S101 - the last option in _NEXT matches any character
        kind, found, end = match.lastgroup, match[0], match.end()
        token = None
        if kind == "comment":
            end = _comment_end(text, pos)
        elif kind == "quote":
            quoted = _QUOTED[found.lower()].match(text, end)
            end = quoted.end() if quoted else -1
            token = found[-1] + quoted[1] if quoted else None
        elif kind == "dollar":
            close = text.find(found, end)
            token = "$" + text[end:close]
            end = close + len(found) if close >= 0 else -1
        elif kind != "skip":
            token = found.lower()
        if end < 0:
            yield Unclosed(line)
            return
        if token == ";":  # noqa: S105 - not a password
            if current:
                yield current
            # A database dump can have rows of data here, which are not SQL.
            if current and current[0].text == "copy" and current[-1].text == "stdin":
                end = text.find("\n\\.", end)
                if end < 0:
                    yield Unclosed(line)
                    return
            current = []
        elif token is not None:
            current.append(Token(token, line))
        line += text.count("\n", pos, end)
        pos = end
    if current:
        yield current
