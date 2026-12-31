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

from breaksec.checks.secrets._per_repo import once_per_repo
from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES

# Where a comment, a string, a text in backticks or a regular expression may start.
_START = re.compile(r"""//|/\*|["'`/]""")
# Inside the ${...} of a text in backticks, braces count too: they tell where the text goes on.
_START_INSIDE = re.compile(r"""//|/\*|["'`/{}]""")
# The "+" after a "*" means "never go back and try again", which keeps hostile files from taking
# long.
_STRING = {
    '"': re.compile(r'"(?:[^"\\\n]|\\.)*+"'),
    "'": re.compile(r"'(?:[^'\\\n]|\\.)*+'"),
}
_REGEX = re.compile(r"/(?:[^/\\\[\n]++|\\.|\[(?:[^\]\\\n]++|\\.)*+\])++/")
MAX_REGEX = 1_000  # characters; a longer one is not recognised
_TEXT_PART = re.compile(r"(?:[^`\\$]++|\\[\s\S]|\$(?!\{))*+")  # up to "`" or "${"
_WHOLE_PART = re.compile(r"(?:[^`\\]++|\\[\s\S])*+")  # up to "`"
# After these words comes a value, so a "/" starts a regular expression.
_KEYWORD = re.compile(
    r"(?<![\w$.#])(?:return|typeof|instanceof|case|in|of|delete|void|new|throw|else|do|yield|await"
    r"|default)$"
)
_AFTER_VALUE = re.compile(r"[\w$)\]]!+$")  # total! / count, in TypeScript
_TESTED = re.compile(r"[dgimsuvy]{0,8}\.(?:test|exec)\(")  # if (x) /a/.test(y)
_NOT_NEWLINE = re.compile(r"[^\n]")
_EXPORT = re.compile(r"^export\b", re.MULTILINE)
_BRACKET = re.compile(r"[()\[\]{}]|^(?:export|import|function|async)\b", re.MULTILINE)
_CLOSES = {")": "(", "]": "[", "}": "{"}
# export can't be inside a function, so it may also follow spaces, a comment, ";" or "}".
_PIECE_START = r"(?:^(?:[^\S\n]++(?=export\b))?|(?<=[;}])[^\S\n]*+(?=export\b))(?P<at>)"

# Formatted code starts only top-level declarations at the beginning of a line.
_PIECE = re.compile(
    _PIECE_START + r"(?P<export>export\s+)?(?P<default>default\s+)?(?:async\s+)?"
    r"(?:function\b\s*\*?\s*(\w+)?|(?:const|let|var|class)\s+(\w+)"
    r"|(?:type|interface|enum|import|declare)\b|(?<=default\s)|(?<=export\s)"
    r"|(?P<commonjs>(?:module\.)?exports(?:\.(\w+))?\s?=(?!=))"
    # app.get("/x", ...) in an Express app
    r"|\w{1,60}\.(?:get|post|put|patch|delete|all|use|route|register|addHook|listen)\b\s?[<(])",
    re.MULTILINE,
)
_NEXT_STATEMENT = re.compile(r";|\n\s*(?:(?:const|let|if|return|await|for|try|export)\b|\}|\n)")
_IMPORT = re.compile(
    r"^[^\S\n]*+import\s([^;\"']{1,500}?)\sfrom\s{1,9}[\"']([^\"'\n]{1,300})", re.M
)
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
    r"^[^\S\n]*+(?:export\s(?:(\*)|\{([^{}]{1,500})\})\s?from\s|(?:module\.)?exports\.(\w{1,80})\s?=\s?"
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
        # Windows line endings: a space keeps every position, and no pattern has to know "\r"
        text = text.replace("\r\n", " \n")
        tokens = _tokens(text)
        self.code = _blank(text, [token for token in tokens if token[2]])
        self.bare = _blank(text, tokens)
        self.pairs = _pairs(self.bare)
        # A directive such as "use client" has to come before any code.
        top = self.code.lstrip()[:200].replace("'", '"')
        if top.startswith('"use strict"'):
            top = top.removeprefix('"use strict"').lstrip("; \t\r\n")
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


def _tokens(text: str, nested: bool = True) -> list[tuple[int, int, bool]]:
    """Where each comment, string and regular expression is: (start, end, is it a comment).

    With `nested`, the code in `${...}` is read as code, so that a backtick in it doesn't end the
    text around it. If that leads nowhere, the file is read again without it.
    """
    tokens: list[tuple[int, int, bool]] = []
    braces: list[int] = []  # for each ${...} we are in: how many "{" are open in it
    outer = 0  # where the outermost text with a ${...} starts
    before, new_line = "", False  # the last code, to tell "a / b" from the start of /b/
    position, comments_end = 0, True

    def add(start: int, end: int, comment: bool) -> None:
        if not braces:  # everything in a ${...} belongs to the text around it
            tokens.append((start, end, comment))

    while match := (_START_INSIDE if braces else _START).search(text, position):
        start, mark = match.start(), match[0]
        code = text[position:start]
        if last := code.rstrip():
            before, new_line = last[-20:], "\n" in code[len(last) :]
        else:
            new_line = new_line or "\n" in code
        previous = text[start - 1 : start]
        position = match.end()

        if mark == "//" and (previous != ":" or text[position : position + 1].isspace()):
            newline = text.find("\n", position)  # "//" without a space after ":" is in a URL
            position = len(text) if newline < 0 else newline
            add(start, position, True)
            continue
        if mark == "/*" and comments_end:
            # Right after a letter, "\" or "[" it is no comment: image/* in the text of a page.
            if not (previous.isalnum() or previous in ("_", "\\", "[")):
                closed = text.find("*/", position)
                if closed >= 0:
                    position = closed + 2
                    new_line = new_line or "\n" in text[start:position]
                    add(start, position, True)
                    continue
                comments_end = False  # nor does a later one end: don't search the rest again
        elif mark in _STRING and previous != "\\":
            # not the apostrophe in "don't", but return'a'
            word = mark == "'" and (previous.isalnum() or previous == "_")
            if not word or _KEYWORD.search(text, max(start - 20, 0), start):
                if found := _STRING[mark].match(text, start):
                    position = found.end()
                    add(start, position, False)
                    before, new_line = ")", False  # a value, like what ")" ends
                    continue
        elif mark == "/" and _starts_regex(text, start, before, new_line):
            if found := _REGEX.match(text, start, start + MAX_REGEX):
                position = found.end()
                add(start, position, False)
                before, new_line = ")", False
                continue
        elif mark == "{":
            braces[-1] += 1
        elif mark == "}" and braces[-1]:
            braces[-1] -= 1
        elif mark == "}" or mark == "`" and previous != "\\":  # a text starts, or goes on
            opened = start
            if mark == "}":
                braces.pop()
                opened = outer
            stop = (_TEXT_PART if nested else _WHOLE_PART).match(text, position).end()
            if text.startswith("`", stop):
                position = stop + 1
                add(opened, position, False)
                before, new_line = ")", False
                continue
            if text.startswith("${", stop):
                if not braces:
                    outer = opened
                braces.append(0)
                position = stop + 2
                before, new_line = "{", False
                continue
            if mark == "}":
                return _tokens(text, nested=False)
        before, new_line = mark, False
    return _tokens(text, nested=False) if braces else tokens


def _starts_regex(text: str, start: int, before: str, new_line: bool) -> bool:
    """Is the "/" at `start` the start of a regular expression, or a division?

    `before` is the code in front of it. If both are possible, it is a division, unless what
    follows can only be a regular expression.
    """
    if not before or _KEYWORD.search(before) or before[-1] in "(,=:[&|?{;*%^~/":
        return True
    if before[-1] == "<":  # </div>
        return False
    if before[-1] in "+-":
        return not before.endswith(("++", "--"))
    if before[-1] == "!":
        return not _AFTER_VALUE.search(before)
    if before.endswith("=>"):
        return True
    # On a new line after "}", but not the "/>" that ends a tag
    if before[-1] == "}" and new_line and text[start + 1 : start + 2] != ">":
        return True
    found = _REGEX.match(text, start, start + MAX_REGEX)
    return bool(found and _TESTED.match(text, found.end()))


def _blank(text: str, tokens: list[tuple[int, int, bool]]) -> str:
    """The text with these parts blanked. Line breaks, and the quotes around a string, stay."""
    parts, done = [], 0
    for start, end, comment in tokens:
        token = text[start:end]
        if comment:
            token = _NOT_NEWLINE.sub(" ", token)
        # Two loose backticks in the text of a page must not hide the code between them.
        elif token[0] != "`" or not _EXPORT.search(token):
            token = token[0] + _NOT_NEWLINE.sub(" ", token[1:-1]) + token[-1]
        parts += [text[done:start], token]
        done = end
    return "".join([*parts, text[done:]])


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
    ends = [m.start("at") for m in found] + [len(bare)]
    # Code before the first declaration, such as `module.exports = ...`, is a piece too.
    return [Piece("", 0, ends[0], False, False)] + [
        Piece(
            m[4] or m[5] or m[7] or "",
            m.start("at"),
            end,
            bool(m["export"]),
            bool(m["default"] or (m["commonjs"] and not m[7])),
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


# Every check reads the same files again, so this holds as many as BREAK reads at all
# (safety.MAX_FILES): with fewer, each check of a larger app reads them all anew. The memory is
# bounded by the size of the code (safety.MAX_TOTAL_BYTES), not by this number.
@lru_cache(maxsize=50_000)
def parse(text: str) -> Source:
    return Source(text)


def is_code(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in CODE_SUFFIXES


@once_per_repo  # the same imports are followed again and again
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
