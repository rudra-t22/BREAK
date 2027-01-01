"""Threat 11: HTML that seems to be escaped is a question, not a certain mistake.

The Semgrep rules trust a few function names, such as escapeHtml. Many apps have a function of
their own, with any name. This check looks for one: it starts at a place that shows HTML, collects
what the value is made of, and sees whether a function that replaces "<" is used in there. If
everything else is a fixed text, a number or a variable made in the same way, the finding says
"please check" (see _seen.py). If anything unknown is left, it stays a certain mistake.

It doesn't try to prove that the code is fine. That depends on the place in the HTML (no escaping
helps in a link or a script), on the exact function, and on what happens after it. An earlier
version did try, and hid real mistakes.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterator
from itertools import accumulate, islice

from breaksec.checks._seen import seen
from breaksec.checks.auth._t01_code import Source, find_declaration, is_code, parse
from breaksec.doors._js_code import expression_end, split_on
from breaksec.models import Finding, Repo

MAX_PLACES = 200  # per file
MAX_PARTS = 30  # of one value; a real page needs a few
MAX_LENGTH = 5_000  # of one part

SEEN = (
    "BREAK saw that a function which seems to escape or test text is used here, so this may be "
    "fine. Check that every value goes through it, that nothing changes the text after it, and "
    "that no value is a link (href, src) or stands in a script."
)

# Where a value is shown as HTML. It starts right after the match.
_ASSIGNED = re.compile(r"\.(?:innerHTML|outerHTML)\s?\+?=(?!=)|[{,]\s?__html\s?:")
_HANDED_OVER = re.compile(
    r"\.(?:insertAdjacentHTML|createContextualFragment|setHTMLUnsafe|html|append|prepend|before|after"
    r"|replaceWith|bindPopup|bindTooltip|setPopupContent|setTooltipContent|setHTML|write|writeln"
    r"|send|end)(\()|\bnew\s\w*Response(\()"
)
# html = ..., html += ..., rows.push(...)
_PUT_IN = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})"
    r"(?:\s?(?::[^=;,(){}\n]{1,60})?\+?=(?![=>])|\.(?:push|unshift)(\())"
)
_CALLED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?:\.([\w$]{1,60}))?(\()")
# HEX.test(color) ? color, and then : "#000"
_TESTED = re.compile(
    r"(?:/[^/\n]{1,200}/\w{0,5}|\b[\w$]{1,60})\.test\(\s?([\w$.]{1,80})\s?\)\s?\?\s?\1(?![\w$.(\[])"
)
_IN_TEXT = re.compile(r"\\.|`|\$\{", re.DOTALL)
_IN_CODE = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[`{}]")
# Code around the values that is not shown itself
_NOT_SHOWN = [
    (re.compile(r"(?<![\w$.?!])[\w$.?!]{1,200}\.length\b"), "0"),  # a number
    (re.compile(r"(?:\([\w$\s,:{}]{0,100}\)|(?<![\w$.])[\w$]{1,60})\s?=>"), " "),  # (post) =>
    # posts.map(...).join("")
    (re.compile(r"(?<![\w$.?!])[\w$.?!]{1,200}\s{0,50}\.map(?=\()|\.join(?=\()"), " "),
    (re.compile(r"(?<![\w$.!=<>&| ])[\w$.!=<>&| ]{1,200}\?(?![.?])"), " "),  # post.open ?
    (re.compile(r"\b(?:return|const|let|var|null|undefined|true|false)\b"), " "),
]
_NAME = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]*")
_PROPERTY = re.compile(r"\.\s*[A-Za-z_$]")

# The code of a function that escapes: it writes &lt; or &#60; or lets the browser do it.
_ESCAPES = re.compile(r"&lt;|&#\$\{|&#60;|\.(?:textContent|innerText)\s?=|\bcreateTextNode\(")
_LIBRARIES = {
    "he", "lodash", "lodash/escape", "lodash.escape", "escape-html", "html-escaper", "validator",
    "entities", "sanitize-html", "xss", "dompurify", "isomorphic-dompurify",
}  # fmt: skip
_CLEANING_NAME = re.compile(r"(?i)default|escape|encode|saniti|xss")


def check(repo: Repo) -> list[Finding]:
    found = []
    for path, text in repo.files.items():
        if is_code(path) and re.search(r"(?i)html|Response|\.(?:send|end|write)\(", text):
            source, shift = parse(text), len(text) - len(text.removeprefix("\ufeff"))
            reader = _Reader(repo, path, source)
            found += [
                seen("t11", path, start + shift, end + shift, SEEN)
                for start, end, value in islice(_places(source), MAX_PLACES)
                if reader.seems_escaped(*value)
            ]
    return found


def _places(source: Source) -> Iterator[tuple[int, int, tuple[int, int]]]:
    """(start, end, where its value is) of everything that shows HTML."""
    bare = source.bare
    for match in _ASSIGNED.finditer(bare):
        end = expression_end(source, match.end(), len(bare))
        # React: the finding is about the whole object, { __html: value }
        yield match.start(), end + 20 if "__html" in match[0] else end, (match.end(), end)
    for match in _HANDED_OVER.finditer(bare):
        opener = match.start(1) if match[1] else match.start(2)
        closer = source.pairs.get(opener)
        parts = split_on(source, opener + 1, closer, ",") if closer else []
        number = 1 if "insertAdjacentHTML" in match[0] else 0
        if closer and len(parts) > number:
            yield match.start(), closer + 1, parts[number]


class _Reader:
    """What the variables of one file are made of, and which functions escape."""

    def __init__(self, repo: Repo, path: str, source: Source) -> None:
        self.repo, self.path, self.source = repo, path, source
        self.values: defaultdict[str, list[int]] = defaultdict(list)  # name -> where they start
        for match in _PUT_IN.finditer(source.bare):
            if len(self.values[match[1]]) < MAX_PARTS:
                self.values[match[1]].append(match.end())
        self.known: dict[str, bool] = {}
        pieces = sorted((piece.start, piece.end) for piece in source.pieces)
        self.starts = [start for start, _ in pieces]
        self.ends = list(accumulate((end for _, end in pieces), max))  # the last end so far

    def seems_escaped(self, start: int, end: int) -> bool:
        """Is a function that escapes used in this value, and do we know everything next to it?"""
        piece = next((p for p in self.source.pieces if p.start <= start < p.end), None)
        todo, names, escaped = [(start, end)], set(), False
        for start, end in todo:  # it grows while we read it
            text, calls = self._without_escaped(start, end)
            escaped = escaped or calls
            unknown = _values(text)
            if end - start > MAX_LENGTH or unknown is None:
                return False
            for name in unknown - names:
                names.add(name)
                places = self.values.get(name, [])
                inside = [at for at in places if piece and piece.start <= at < piece.end]
                found = inside or [at for at in places if not self._in_function(at)]
                todo += [(at, self._end(at)) for at in found]
                if not found or len(todo) > MAX_PARTS:
                    return False
        return escaped

    def _in_function(self, at: int) -> bool:
        """A variable of another function is not the one that is used here."""
        before = bisect_right(self.starts, at)
        return before > 0 and at < self.ends[before - 1]

    def _end(self, start: int) -> int:
        """Where the value ends that is put into a variable here."""
        if self.source.bare[start - 1] == "(":  # rows.push(...)
            return self.source.pairs.get(start - 1, start)
        return expression_end(self.source, start, min(start + MAX_LENGTH, len(self.source.bare)))

    def _without_escaped(self, start: int, end: int) -> tuple[str, bool]:
        """This code without what it gives to functions that escape, and whether there is one."""
        end = min(end, start + MAX_LENGTH + 1)
        code, tested = _TESTED.subn("0", self.source.code[start:end])
        parts, at, end = [], 0, len(code)
        for call in _CALLED.finditer(code):
            if call.start() >= at and self._escapes(call[1], call[2] or ""):
                closer = _closer(code, call.start(3), end)
                parts += [code[at : call.start()], "0"]
                at = closer + 1
        return "".join([*parts, code[at:]]), bool(parts or tested)

    def _escapes(self, name: str, method: str) -> bool:
        """Does this function of the repo, or of a library, look like one that escapes?"""
        original, package = self.source.imports.get(name, ("", ""))
        if package in _LIBRARIES:
            return bool(_CLEANING_NAME.search(method or original))
        if method:
            return False
        if name not in self.known:
            path, piece = find_declaration(self.repo, self.path, name) or (self.path, None)
            code = parse(self.repo.files[path]).code[piece.start : piece.end] if piece else ""
            self.known[name] = len(code) < MAX_LENGTH and bool(_ESCAPES.search(code))
        return self.known[name]


def _values(code: str) -> set[str] | None:
    """The variables whose values are shown, or None if there is anything else, such as
    `post.title` or `render(post)`. Fixed texts, numbers and conditions don't matter."""
    code = _without_texts(code)
    for pattern, other in _NOT_SHOWN:
        code = pattern.sub(other, code)
    return None if _PROPERTY.search(code) else set(_NAME.findall(code))


def _without_texts(code: str) -> str:
    """`<b>${name}</b>` + "!" becomes 0+(name) + 0: the same code without the fixed texts."""
    parts, around, at = [], [], 0  # around: the "`", "${" and "{" that we are in
    while True:
        in_text = around[-1:] == ["`"]
        mark = (_IN_TEXT if in_text else _IN_CODE).search(code, at)
        if not in_text:
            parts.append(code[at : mark.start() if mark else len(code)])
        if not mark:
            return "".join(parts) + ("?.unclosed" if around else "")
        at = mark.end()
        if mark[0] == "`" and in_text:
            around.pop()
        elif mark[0] in ("`", "${", "{"):
            around.append(mark[0])
            parts.append({"`": "0", "${": "+(", "{": "{"}[mark[0]])
        elif mark[0] == "}":
            parts.append(")" if around[-1:] == ["${"] else "}")
            around = around[:-1]
        elif not in_text:
            parts.append("0")


def _closer(code: str, opener: int, end: int) -> int:
    """The bracket that closes this one. Also in a ${...}, where the reader keeps no pairs."""
    depth = 0
    for match in re.compile(r"[()]").finditer(code, opener, end):
        depth += 1 if match[0] == "(" else -1
        if not depth:
            return match.start()
    return end
