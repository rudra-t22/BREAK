"""Read JavaScript and TypeScript well enough for threats 1, 2 and 8.

These threats depend on a file's path, on other files (a layout, a middleware, an imported
helper) and on whole functions. Semgrep sees one file at a time under a neutral name, so
they are Python checks. This is not a full parser. It needs only three things: text without
comments, which bracket closes which, and where each top-level declaration starts.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from itertools import islice
from pathlib import PurePosixPath
from posixpath import dirname, join, normpath

from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES

# Comments, strings and regular expressions, whichever starts first. The "+" after a "*"
# means "never go back and try again", which keeps hostile files from taking long.
# A "/*" right after a letter, "\" or "[" is no comment: image/* or .replace(/\/*$/, "").
_TOKEN = re.compile(
    r"""
      (?P<comment> (?<!:)//[^\n]* | (?<![\w\\\[])/\*(?:[^*]|\*(?!/))*+(?P<closed>\*/)? )
    | (?<!\\)"(?:[^"\\\n]|\\.)*+"
    | (?<![\w\\])'(?:[^'\\\n]|\\.)*+'          # not the apostrophe in "don't"
    | (?<!\\)`(?:[^`\\]|\\[\s\S])*+`
    | (?<=[(,=:\[!&|?{;])\s{0,3}/(?![*/])(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.){0,99}\]){1,300}+/
    """,
    re.VERBOSE,
)
_NOT_NEWLINE = re.compile(r"[^\n]")
_EXPORT = re.compile(r"^export\b", re.MULTILINE)
_BRACKET = re.compile(r"[()\[\]{}]|^(?:export|import|function|async)\b", re.MULTILINE)
_CLOSES = {")": "(", "]": "[", "}": "{"}

# Formatted code starts only top-level declarations at the beginning of a line.
_PIECE = re.compile(
    r"^(?P<export>export\s+)?(?P<default>default\s+)?(?:async\s+)?"
    r"(?:function\b\s*\*?\s*(\w+)?|(?:const|let|var|class)\s+(\w+)"
    r"|(?:type|interface|enum|import|declare)\b|(?<=default\s)|(?<=export\s)"
    r"|(?P<commonjs>(?:module\.)?exports(?:\.(\w+))?\s?=(?!=))"
    # app.get("/x", ...) in an Express app
    r"|\w{1,60}\.(?:get|post|put|patch|delete|all|use|route|register|addHook|listen)\b\s?[<(])",
    re.MULTILINE,
)
_NEXT_STATEMENT = re.compile(r";|\n\s*(?:(?:const|let|if|return|await|for|try|export)\b|\}|\n)")
_IMPORT = re.compile(r"^import\s([^;\"']{1,500}?)\sfrom\s{1,9}[\"']([^\"'\n]{1,300})", re.M)
# (parameters) => { "use server"; ... }
INLINE_ACTION = re.compile(
    r"(\([^()]{0,500}\))\s*(?::[^{}]{0,100})?(?:=>\s*)?(\{)\s*[\"']use server[\"']"
)
# const { requireAdmin } = require("./auth")
_REQUIRE = re.compile(
    r"^(?:const|let|var)\s([^=;\"']{1,500}?)\s?=\s?require\(\s?[\"']([^\"'\n]{1,300})", re.M
)
_DEFAULT_NAME = re.compile(
    r"(?:export\s++default\s|module\.exports\s?=)\s*+(?:\w++\()*+(\w++)\)*+\s*+;?\s*+$"
)
# export * from "./a", export { a as b } from "./a", module.exports.a = require("./a")
_PASSED_ON = re.compile(
    r"^(?:export\s(?:(\*)|\{([^{}]{1,500})\})\s?from\s|(?:module\.)?exports\.(\w{1,80})\s?=\s?"
    r"require\(\s?)[\"']([^\"'\n]{1,300})[\"']",
    re.MULTILINE,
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
        # A directive such as "use client" has to come before any code.
        top = self.code.lstrip()[:200].replace("'", '"')
        self.is_client = top.startswith('"use client"')
        self.is_server_actions = top.startswith('"use server"')
        self.pieces = _pieces(self.bare)
        self.by_name = {p.name: p for p in reversed(self.pieces) if p.name}
        self.imports = _imports(self.code)

    def line(self, position: int) -> int:
        return self.code.count("\n", 0, position) + 1

    def statement_end(self, start: int, limit: int = 500) -> int:
        """Roughly where a statement ends: at ";", or before a line that starts a new one."""
        end = _NEXT_STATEMENT.search(self.bare, start, start + limit)
        return end.start() if end else min(start + limit, len(self.bare))


def _blank(token: re.Match[str]) -> str:
    text = token[0]
    if token["comment"]:
        # "/*" that never ends is no comment: `app/*` in the text of a page, for example.
        if text.startswith("/*") and not token["closed"]:
            return text
        return _NOT_NEWLINE.sub(" ", text)
    # Two loose backticks in the text of a page must not hide the code between them.
    if text[0] == "`" and _EXPORT.search(text):
        return text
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
        Piece(
            m[3] or m[4] or m[6] or "",
            m.start(),
            end,
            bool(m["export"]),
            bool(m["default"] or (m["commonjs"] and not m[6])),
        )
        for m, end in zip(found, ends[1:], strict=True)
    ]


def _imports(code: str) -> dict[str, tuple[str, str]]:
    """Local name -> (name in the other file, or "default"; where it is imported from)."""
    names = {}
    for match in [*_IMPORT.finditer(code), *_REQUIRE.finditer(code)]:
        default, _, named = match[1].partition("{")
        for part in default.split(","):  # Name, or * as name
            for word in re.findall(r"\w+", part)[-1:]:
                names[word] = ("default", match[2])
        for part in named.replace("}", "").split(","):
            words = [w for w in re.findall(r"\w+", part) if w != "type"]
            if words:
                names[words[-1]] = (words[0], match[2])
    return names


@lru_cache(maxsize=5_000)  # every check reads the same files again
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
    elif source.startswith(("@", "#", "src/")):
        # @shared/schema or @controllers/admin: usually named after the folder that they mean.
        short = source.lstrip("@#")
        folders = PurePosixPath(path).parents[:20]
        bases = [(folder / src / short).as_posix() for folder in folders for src in ("", "src")]
    else:
        return None  # an npm package
    # TypeScript lets you write "./auth.js" for auth.ts.
    bases += [base.removesuffix(".js") for base in bases if base.endswith(".js")]
    files = (base + ending for base in bases for ending in _ENDINGS)
    return next((f for f in files if f in repo.files and is_code(f)), None)


def exported_by(repo: Repo, file: str, name: str) -> tuple[str, str]:
    """An index.ts often only passes on what other files export. Which file really has `name`?"""
    for _ in range(3):
        source = parse(repo.files[file])
        if name in source.by_name:
            break
        for match in islice(_PASSED_ON.finditer(source.code), 100):
            other = imported_file(repo, file, match[4])
            if not other:
                continue
            if match[1] == "*" and name in parse(repo.files[other]).by_name:
                file = other
                break
            if match[3] == name:  # module.exports.users = require("./users")
                file, name = other, "default"
                break
            words = [part.split() for part in (match[2] or "").split(",")]
            original = next((w[0] for w in words if w and w[-1] == name), "")
            if original:  # export { default as users } from "./users"
                file, name = other, original
                break
        else:
            break
    return file, name


def find_declaration(repo: Repo, path: str, name: str) -> tuple[str, Piece] | None:
    """Where a name used in this file is declared: in this file, or in one it imports."""
    source = parse(repo.files[path])
    if name in source.by_name and name not in source.imports:
        return path, source.by_name[name]
    original, origin = source.imports.get(name, ("", ""))
    file = imported_file(repo, path, origin)
    if file and original != "default":
        file, original = exported_by(repo, file, original)
    for piece in parse(repo.files[file]).pieces if file else ():
        if piece.default if original == "default" else piece.name == original:
            return file, piece
    return None


def default_export(source: Source) -> list[tuple[int, int]]:
    """Where `export default function A` is, or `export default A` and the A it means."""
    for piece in source.pieces:
        if piece.default:
            name = _DEFAULT_NAME.search(source.bare[piece.start : piece.end])
            named = source.by_name.get(name[1]) if name and not piece.name else None
            return [(p.start, p.end) for p in (named, piece) if p]
    return []


def bound_names(target: str) -> list[str]:
    """The names that `a`, `{ a, b: { c }, ...rest }` or `[a, b]` creates."""
    parts = (part.split("=")[0].split(":")[-1] for part in target.split(","))
    names = (part.strip(" .{}[]\r\n\t") for part in parts)
    return [name for name in names if name]
