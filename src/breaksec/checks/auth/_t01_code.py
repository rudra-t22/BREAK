"""Read JavaScript and TypeScript well enough for threats 1, 2 and 8.

These threats depend on a file's path, on other files (a layout, a middleware, an imported
helper) and on whole functions. Semgrep sees one file at a time under a neutral name, so
they are Python checks. This is not a full parser. It needs only three things: text without
comments, which bracket closes which, and where each top-level declaration starts.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath
from posixpath import dirname, join, normpath

from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES

# Comments, strings and regular expressions, whichever starts first. The "+" after a "*"
# means "never go back and try again", which keeps hostile files from taking long.
_TOKEN = re.compile(
    r"""
      (?P<comment> (?<!:)//[^\n]* | /\*(?:[^*]|\*(?!/))*+(?P<closed>\*/)? )
    | (?<!\\)"(?:[^"\\\n]|\\.)*+"
    | (?<![\w\\])'(?:[^'\\\n]|\\.)*+'          # not the apostrophe in "don't"
    | (?<!\\)`(?:[^`\\]|\\[\s\S])*+`
    | (?<=[(,=:\[!&|?{;])\s{0,3}/(?![*/])(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.){0,99}\]){1,300}+/
    """,
    re.VERBOSE,
)
_NOT_NEWLINE = re.compile(r"[^\n]")
_BRACKET = re.compile(r"[()\[\]{}]|^(?:export|import|function|async)\b", re.MULTILINE)
_CLOSES = {")": "(", "]": "[", "}": "{"}

# Formatted code starts only top-level declarations at the beginning of a line.
_PIECE = re.compile(
    r"^(?P<export>export\s+)?(?P<default>default\s+)?(?:async\s+)?"
    r"(?:function\b\s*\*?\s*(\w+)?|(?:const|let|var|class)\s+(\w+)"
    r"|(?:type|interface|enum|import|declare)\b|(?<=default\s)|(?<=export\s))",
    re.MULTILINE,
)
_WORD_BEFORE = re.compile(r"[\w$.?!]+\Z")
_IMPORT = re.compile(r"^import\s([^;\"']{1,500}?)\sfrom\s{1,9}[\"']([^\"'\n]{1,300})", re.M)
_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,80}|\{(?:[^{}]|\{[^{}]{0,200}\}){0,500}\}|\[[^\[\]]{0,200}\])"
    r"(?:\s?:[^=\n;]{0,200})?\s?=(?![=>])\s*"
)
_ENDINGS = ("", ".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.tsx", "/index.js", "/index.jsx")


@dataclass(frozen=True)
class Piece:
    """One top-level declaration: a function, a component, a constant..."""

    name: str
    start: int
    end: int
    exported: bool
    default: bool


class Source:
    """One code file. `code` has no comments; `bare` has no strings either.

    Both are equally long and have the same line breaks, so a position means the same in both.
    """

    def __init__(self, text: str) -> None:
        text = text.removeprefix("\ufeff")  # an invisible mark that some editors add
        self.code = _TOKEN.sub(lambda m: _blank(m) if m["comment"] else m[0], text)
        self.bare = _TOKEN.sub(_blank, text)
        self.pairs = _pairs(self.bare)
        self._newlines = [m.start() for m in re.finditer("\n", text)]
        # A directive such as "use client" has to come before any code.
        top = self.code.lstrip()[:200].replace("'", '"')
        self.is_client = top.startswith('"use client"')
        self.is_server_actions = top.startswith('"use server"')
        self.pieces = _pieces(self.bare)
        self.by_name = {p.name: p for p in reversed(self.pieces) if p.name}
        self.imports = _imports(self.code)

    def line(self, position: int) -> int:
        return bisect_left(self._newlines, position) + 1

    def statement_end(self, start: int, limit: int = 2000) -> int:
        """Where a statement ends: at ";" or a line end, but not inside brackets."""
        position, last = start, min(start + limit, len(self.bare))
        while position < last:
            char = self.bare[position]
            if char in "([{":
                position = self.pairs.get(position, position)
            elif char in ";)]}":
                return position
            elif char == "\n" and self.bare[start:position].strip():
                # `.eq(...)` on the next line still belongs to this statement.
                if self.bare[position : position + 80].lstrip()[:1] not in tuple(".?:&|"):
                    return position
            position += 1
        return last

    def expression_start(self, position: int) -> int:
        """Go back from the dot in `(await db())\n  .from(` to where the expression starts."""
        for _ in range(20):  # longer chains hardly exist outside hostile files
            before = position
            if self.bare[position] == ".":  # it may be on the line below the rest
                low = max(position - 200, 0)
                position = low + len(self.bare[low:position].rstrip())
            if self.bare[position - 1 : position] in (")", "]"):
                position = self.pairs.get(position - 1, position)
            else:
                word = _WORD_BEFORE.search(self.bare, max(position - 100, 0), position)
                position = word.start() if word else position
            if position == before or position == 0:
                break
        return position


def _blank(token: re.Match[str]) -> str:
    text = token[0]
    if token["comment"]:
        # "/*" that never ends is no comment: `app/*` in the text of a page, for example.
        if text.startswith("/*") and not token["closed"]:
            return text
        return _NOT_NEWLINE.sub(" ", text)
    return text[0] + _NOT_NEWLINE.sub(" ", text[1:-1]) + text[-1]


def _pairs(bare: str) -> dict[int, int]:
    """The position of each bracket -> the position of its partner."""
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for match in _BRACKET.finditer(bare):
        char, position = match[0], match.start()
        if len(char) > 1:
            stack.clear()  # a new top-level statement, so forget brackets we misread
        elif char in "([{":
            stack.append(position)
        elif stack and bare[stack[-1]] == _CLOSES[char]:
            opener = stack.pop()
            pairs[opener], pairs[position] = position, opener
    return pairs


def _pieces(bare: str) -> list[Piece]:
    found = list(_PIECE.finditer(bare))
    ends = [m.start() for m in found] + [len(bare)]
    # Code before the first declaration, such as `module.exports = ...`, is a piece too.
    return [Piece("", 0, ends[0], False, False)] + [
        Piece(m[3] or m[4] or "", m.start(), end, bool(m["export"]), bool(m["default"]))
        for m, end in zip(found, ends[1:], strict=True)
    ]


def _imports(code: str) -> dict[str, tuple[str, str]]:
    """Local name -> (name in the other file, or "default"; where it is imported from)."""
    names = {}
    for match in _IMPORT.finditer(code):
        default, _, named = match[1].partition("{")
        for word in re.findall(r"\w+", default)[:1]:
            names[word] = ("default", match[2])
        for part in named.replace("}", "").split(","):
            words = [w for w in re.findall(r"\w+", part) if w != "type"]
            if words:
                names[words[-1]] = (words[0], match[2])
    return names


@lru_cache(maxsize=500)
def parse(text: str) -> Source:
    return Source(text)


def is_code(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in CODE_SUFFIXES


def imported_file(repo: Repo, path: str, source: str) -> str | None:
    """The file in this repo that `from "source"` means, if any."""
    if source.startswith("."):
        bases = [normpath(join(dirname(path), source))]
    elif source.startswith(("@/", "~/")):
        # Usually the project folder or its src/. This file is somewhere below that.
        bases = [(folder / source[2:]).as_posix() for folder in PurePosixPath(path).parents[:20]]
    else:
        return None  # an npm package
    files = (base + ending for base in bases for ending in _ENDINGS)
    return next((f for f in files if f in repo.files and is_code(f)), None)


def find_declaration(repo: Repo, path: str, name: str) -> tuple[str, Piece] | None:
    """Where a name used in this file is declared: in this file, or in one it imports."""
    source = parse(repo.files[path])
    if name in source.by_name:
        return path, source.by_name[name]
    if name not in source.imports:
        return None
    original, origin = source.imports[name]
    file = imported_file(repo, path, origin)
    if file is None:
        return None
    other = parse(repo.files[file])
    default = next((p for p in other.pieces if p.default), None)
    piece = default if original == "default" else other.by_name.get(original)
    return (file, piece) if piece else None


def bound_names(target: str) -> list[str]:
    """The names that `a`, `{ a, b: { c }, ...rest }` or `[a, b]` creates."""
    parts = (part.split("=")[0].split(":")[-1] for part in target.split(","))
    names = (part.strip(" .{}[]\r\n\t") for part in parts)
    return [name for name in names if name]


def assignments(source: Source, start: int, end: int) -> list[tuple[str, int]]:
    """(what is on the left, where the right side starts) for each const, let and var."""
    return [(m[1], m.end()) for m in _ASSIGN.finditer(source.code, start, end)]
