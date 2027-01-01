"""Threat 11: HTML that seems to be escaped is a question, not a certain mistake.

The Semgrep rules trust a few function names, such as escapeHtml. Many apps have a function of
their own, with any name. This check looks for one: it starts at a place that shows HTML, collects
what the value is made of, and sees whether a function that replaces "<" is used in there, and
whether no value stands in it as it is. Then the finding says "please check" (see _harmless.py).

It doesn't try to prove that the code is fine. That depends on the place in the HTML (no escaping
helps in a link or a script), on the exact function, and on what happens after it. An earlier
version did try, and hid real mistakes.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from itertools import islice

from breaksec.checks._harmless import seen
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
# The names whose value is shown: `html` or `rows.join("")`, but not `posts.map(...)`.
_SHOWN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?![\w$(:]|\s?\??\.(?!join\b))")
_CALLED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?:\.([\w$]{1,60}))?(\()")
# A value that is shown as it is: ${post.title}, "<b>" + post.title, or nothing else than that
_PATH = r"[A-Za-z_$][\w$]{0,60}(?:[?!]?\.[\w$]{1,60}){1,6}(?<!\.length)"
_AS_IT_IS = re.compile(
    rf"\$\{{\s?{_PATH}\s?\}}|(?<!\+)\+\s{{0,20}}{_PATH}\s{{0,20}}(?=[+;,)]|\Z)|\A\s{{0,20}}{_PATH}\s{{0,20}}\Z"
)
# ${title}: as it is too, if the name is a parameter and not a variable that we can look at
_NAME_ALONE = re.compile(r"\$\{\s?([A-Za-z_$][\w$]{0,60})\s?\}")
_TESTED = re.compile(r"\.test\([\w$.]{1,60}\)\s?\?")  # HEX.test(color) ? color : "#000"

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

    def seems_escaped(self, start: int, end: int) -> bool:
        """Is a function that escapes used in this value, and is nothing shown as it is?"""
        piece = next((p for p in self.source.pieces if p.start <= start < p.end), None)
        todo, names, escaped = [(start, end)], set(), False
        for start, end in todo:  # it grows while we read it
            text, calls = self._without_escaped(start, min(end, start + MAX_LENGTH))
            alone = set(_NAME_ALONE.findall(text))
            if _AS_IT_IS.search(text) or alone - self.values.keys() - self.source.imports.keys():
                return False
            escaped = escaped or calls or bool(_TESTED.search(text))
            for name in set(_SHOWN.findall(text)) - names:
                names.add(name)
                for at in self.values.get(name, ()):
                    if piece and piece.start <= at < piece.end and len(todo) < MAX_PARTS:
                        todo.append((at, self._end(at)))
        return escaped

    def _end(self, start: int) -> int:
        """Where the value ends that is put into a variable here."""
        if self.source.bare[start - 1] == "(":  # rows.push(...)
            return self.source.pairs.get(start - 1, start)
        return expression_end(self.source, start, min(start + MAX_LENGTH, len(self.source.bare)))

    def _without_escaped(self, start: int, end: int) -> tuple[str, bool]:
        """This code without what it gives to functions that escape, and whether there is one."""
        code, parts, at = self.source.code, [], start
        for call in _CALLED.finditer(code, start, end):
            if call.start() >= at and self._escapes(call[1], call[2] or ""):
                closer = _closer(code, call.start(3), end)
                parts.append(code[at : call.start()])
                at = closer + 1
        return "".join([*parts, code[at:end]]), bool(parts)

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


def _closer(code: str, opener: int, end: int) -> int:
    """The bracket that closes this one. Also in a ${...}, where the reader keeps no pairs."""
    depth = 0
    for match in re.compile(r"[()]").finditer(code, opener, end):
        depth += 1 if match[0] == "(" else -1
        if not depth:
            return match.start()
    return end
