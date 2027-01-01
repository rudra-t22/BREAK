"""Threat 11: HTML whose every changing part is escaped is no mistake.

The Semgrep rules trust a few function names, such as escapeHtml. This check reads the code
instead. It starts at a place that shows HTML and follows the value back: through variables, lists
that are filled and joined, and functions of this repo. If every part that isn't written in the
code itself is a number, or was cleaned by a function that really escapes "<", it hands over a mark
(see _harmless.py). Whatever it doesn't understand counts as harmful, so the finding stays.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from itertools import islice
from typing import NamedTuple

from breaksec.checks._harmless import harmless
from breaksec.checks.auth._t01_code import Source, find_declaration, is_code, parse
from breaksec.doors._js_code import expression_end, split_on
from breaksec.models import Finding, Repo

MAX_PLACES = 200  # per file
MAX_STEPS = 3_000  # per place; a real page needs a few dozen
MAX_DEPTH = 25

# Where a value is shown as HTML. It starts right after the match.
_ASSIGNED = re.compile(r"\.(?:innerHTML|outerHTML)\s?\+?=(?!=)")
_HANDED_OVER = re.compile(
    r"\.(?:insertAdjacentHTML|createContextualFragment|setHTMLUnsafe|html|append|prepend|before|after"
    r"|replaceWith|bindPopup|bindTooltip|setPopupContent|setTooltipContent|setHTML|write|writeln"
    r"|send|end)(\()|\bnew\s\w*Response(\()"
)
_REACT = re.compile(r"(\{)\s*__html\s?:")

# Where a part stands in the HTML. Escaping "<" is enough in a text; between quotes, the quotes
# have to be escaped too; and no escaping helps in a link (javascript:...) or in a script.
TEXT, QUOTED, NEVER = range(3)
_IN_TAG = re.compile(r"<[a-zA-Z!/][^<>]*$")
_IN_QUOTES = re.compile(r"=\s*(?:\"[^\"]*|'[^']*)$")
_LINK = re.compile(
    r"(?i)(?:[\s\"']|^)(?:xlink:)?(?:href|action|formaction|srcdoc|data|on\w+"
    r"|(?<!<img )src)\s*=\s*[\"']?$"
    r"|\bon\w+\s*=\s*(?:\"[^\"]*|'[^']*)$"
)
_IN_SCRIPT = re.compile(r"(?is)<(?:script|style)\b(?!.*</(?:script|style))")

_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_CALL = re.compile(r"(?:new\s+)?[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*$")
_NUMBER = re.compile(
    r"-?\d[\d._]*|true|false|null|undefined|(?:\w+!?\??\.)+(?:length|size)|(?:\w+\.)+getTime\(\)"
)
_MAKES_NUMBER = re.compile(r"Number|parseInt|parseFloat|Math\.\w+|encodeURIComponent|Date\.now")
_KEEPS = {"trim", "trimEnd", "trimStart", "toLowerCase", "toUpperCase", "concat", "toString"}
_KEEPS_LIST = {"filter", "slice", "reverse", "sort", "toSorted", "toReversed", "concat", "flat"}
# "<" is replaced: .replace(/</g, "&lt;"), .replace(/[&<>"']/g, ...), .replaceAll("<", "&lt;")
_REPLACED = re.compile(r"\.replace(?:All)?\(\s*")
_ONE = re.compile(
    r"/(?P<group>\[(?!\^)[^\]\n]{1,40}\]|[^\\\[\]()/|\n])/(?P<flags>[a-z]*)|[\"'](.)[\"']"
)
# The browser escapes "<" itself: div.textContent = text; return div.innerHTML
_BY_BROWSER = re.compile(
    r"(\w+)\.(?:textContent|innerText)\s?=\s?[^;\n]+[;\n][\s\S]*?return\s+\1\.innerHTML\b"
    r"|(\w+)\.appendChild\(\s?document\.createTextNode\([^;\n]+[;\n][\s\S]*?return\s+\2\.innerHTML\b"
)
# package -> its functions that escape or clean ("default": the import itself)
_LIBRARIES = {
    "he": {"encode", "escape"},
    "lodash": {"escape"},
    "lodash/escape": {"default"},
    "lodash.escape": {"default"},
    "escape-html": {"default"},
    "html-escaper": {"escape"},
    "validator": {"escape"},
    "entities": {"encodeHTML", "escapeUTF8", "encodeXML", "escape"},
    "sanitize-html": {"default"},
    "xss": {"default", "filterXSS"},
    "dompurify": {"sanitize"},
    "isomorphic-dompurify": {"sanitize"},
}
# A test of the whole text, with nothing in it that lets "<" or a quote through
_WHOLE_TEXT = re.compile(
    r"/\^(?:[^\\./\[\]$\"'<>]|\\[dw.\-/]|\[(?!\^)(?:[^\\\]\"'<>]|\\[dw.\-/])*\])*\$/i?$"
)


def check(repo: Repo) -> list[Finding]:
    found = []
    for path, text in repo.files.items():
        if not is_code(path) or not re.search(r"(?i)html|Response|\.(?:send|end|write)\(", text):
            continue
        source, shift = parse(text), len(text) - len(text.removeprefix("\ufeff"))
        for start, end, value in islice(_places(source), MAX_PLACES):
            if _Reader(repo).is_harmless(_Code(path, source), value):
                found.append(harmless("t11", path, start + shift, end + shift))
    return found


def _places(source: Source) -> Iterator[tuple[int, int, tuple[int, int]]]:
    """(start, end, where its value is) of everything that shows HTML."""
    bare = source.bare
    for match in _ASSIGNED.finditer(bare):
        end = expression_end(source, match.end(), len(bare))
        yield match.start(), _trim(source, match.end(), end)[1], (match.end(), end)
    for match in _HANDED_OVER.finditer(bare):
        opener = match.start(1) if match[1] else match.start(2)
        closer = source.pairs.get(opener)
        if closer:
            parts = split_on(source, opener + 1, closer, ",")
            number = 1 if "insertAdjacentHTML" in match[0] else 0
            if len(parts) > number:
                yield match.start(), closer + 1, parts[number]
    for match in _REACT.finditer(bare):
        closer = source.pairs.get(match.start(1))
        if closer:
            value = split_on(source, match.end(), closer, ",")
            if len([part for part in value if bare[slice(*part)].strip()]) == 1:
                yield match.start(), closer + 1, value[0]


def _trim(source: Source, start: int, end: int) -> tuple[int, int]:
    """Without the spaces around it, and without brackets around all of it."""
    bare = source.bare
    while True:
        while start < end and bare[start].isspace():
            start += 1
        while end > start and (bare[end - 1].isspace() or bare[end - 1] == ";"):
            end -= 1
        if bare[start : start + 1] == "(" and source.pairs.get(start) == end - 1:
            start, end = start + 1, end - 1
        else:
            return start, end


class _Code(NamedTuple):
    """Some code, and for the code in a ${...}: the code around it, and where it stands there."""

    path: str
    source: Source
    outer: _Code | None = None
    at: int = 0


@lru_cache(maxsize=2_000)
def _template(text: str) -> tuple[tuple[str, str], ...]:
    """(the text before it, the code) of each ${...} in a text in backticks."""
    found, at, start = [], 1, 1
    while (opener := text.find("${", at)) >= 0 and len(found) < 300:
        if text[opener - 1] == "\\":
            at = opener + 2
            continue
        # Read on from the brace, so that a "}" in a text or a text in a text doesn't end it
        inner = Source("(" + text[opener + 1 :])
        closer = inner.pairs.get(1)
        if closer is None:
            return (("", "?"),)  # not understood
        found.append((text[start:opener], text[opener + 2 : opener + closer]))
        at = start = opener + closer + 1
    return tuple(found)


class _Reader:
    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self.steps = 0
        self.busy: set[tuple[str, int]] = set()  # the variables that we are following

    def is_harmless(self, code: _Code, value: tuple[int, int]) -> bool:
        try:
            return self._value(code, *value, TEXT, 0)
        except _TooMuch:
            return False

    def _value(self, code: _Code, start: int, end: int, where: int, depth: int) -> bool:
        """Is this expression harmless at this place in the HTML?"""
        self.steps += 1
        if self.steps > MAX_STEPS or depth > MAX_DEPTH:
            raise _TooMuch
        source = code.source
        start, end = _trim(source, start, end)
        bare, text = source.bare[start:end], source.code[start:end]
        if cast := re.search(r"(?:\s+as\s+[\w\[\]]+|!)$", bare):
            return self._value(code, start, start + cast.start(), where, depth + 1)
        if bare.startswith("await "):
            return self._value(code, start + 6, end, where, depth + 1)
        if not bare:
            return False

        def each(spans: list[tuple[int, int]]) -> bool:
            return all(self._value(code, a, b, where, depth + 1) for a, b in spans)

        question = split_on(source, start, end, "?")
        if len(question) > 1 and not bare[question[0][1] - start + 1 :].startswith((".", "?")):
            condition, rest = question[0], (question[0][1] + 1, end)
            answers = split_on(source, *rest, ":")
            if len(question) != 2 or len(answers) != 2:
                return False
            checked = self._passed_test(code, condition)
            first = source.code[slice(*answers[0])].strip()
            return (bool(first) and first == checked or each(answers[:1])) and each(answers[1:])
        for operator in ("??", "||"):
            if len(parts := split_on(source, start, end, operator)) > 1:
                return each(parts)
        if len(parts := split_on(source, start, end, "&&")) > 1:
            return each(parts[-1:])
        if len(parts := split_on(source, start, end, "+")) > 1:
            return self._joined(code, parts, where, depth)
        if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'`" and not bare[1:-1].strip():
            if text[0] != "`":
                return True
            return self._in_template(code, text, start, where, depth)
        if _NUMBER.fullmatch(bare):
            return True
        if _NAME.fullmatch(bare):
            return self._name(code, bare, start, where, depth)
        return self._call(code, start, end, where, depth)

    def _joined(self, code: _Code, parts: list[tuple[int, int]], where: int, depth: int) -> bool:
        """ "<b>" + escape(name) + "</b>": where a part stands depends on the text before it."""
        before = ""
        for start, end in parts:
            place = max(where, _where(before))
            if not self._value(code, start, end, place, depth + 1):
                return False
            text = code.source.code[slice(*_trim(code.source, start, end))]
            before += text[1:-1] if text[:1] in ("'", '"', "`") else "x"
        return True

    def _in_template(self, code: _Code, text: str, at: int, where: int, depth: int) -> bool:
        before = ""
        for static, expression in _template(text):
            before += static
            inner = _Code(code.path, parse(expression), code, at)
            place = max(where, _where(before))
            if not self._value(inner, 0, len(expression), place, depth + 1):
                return False
            before += "x"
        return True

    def _call(self, code: _Code, start: int, end: int, where: int, depth: int) -> bool:
        source = code.source
        opener = source.pairs.get(end - 1, end) if source.bare[end - 1] == ")" else end
        name = source.bare[start:opener].strip()
        if opener >= end or not name:
            return False
        if _MAKES_NUMBER.fullmatch(name):
            return True
        if _CALL.match(name) and self._cleans(code, name, start, where, depth):
            return True
        dot = source.bare.rfind(".", start, opener)
        method = source.bare[dot + 1 : opener].strip()
        before = dot - (source.bare[dot - 1] == "?")
        if dot < 0 or not _NAME.fullmatch(method):
            # row(score): a function of this repo that builds HTML itself
            found = _NAME.fullmatch(name) and self._function(code, name, start)
            return bool(found) and self._answers(*found, where, depth)
        if method == "toFixed":
            return True
        if method in _KEEPS:
            arguments = split_on(source, opener + 1, end - 1, ",")
            return self._value(code, start, before, where, depth + 1) and all(
                self._value(code, a, b, where, depth + 1)
                for a, b in arguments
                if source.bare[a:b].strip()
            )
        if method in ("toLocaleDateString", "toLocaleTimeString", "toLocaleString"):
            return bool(re.match(r"new Date\(", source.bare[start:before]))
        if method == "join":
            glue = source.bare[opener + 1 : end - 1].strip()
            return (not glue or self._value(code, opener + 1, end - 1, where, depth + 1)) and (
                self._list(code, start, before, where, depth + 1)
            )
        return False

    def _list(self, code: _Code, start: int, end: int, where: int, depth: int) -> bool:
        """Is everything in this list harmless?"""
        self.steps += 1
        if self.steps > MAX_STEPS or depth > MAX_DEPTH:
            raise _TooMuch
        source = code.source
        start, end = _trim(source, start, end)
        bare = source.bare[start:end]
        if bare.startswith("await "):
            return self._list(code, start + 6, end, where, depth + 1)
        if _NAME.fullmatch(bare):
            return self._name(code, bare, start, where, depth, as_list=True)
        if bare.startswith("[") and source.pairs.get(start) == end - 1:
            return all(
                self._value(code, a, b, where, depth + 1)
                for a, b in split_on(source, start + 1, end - 1, ",")
                if source.bare[a:b].strip()
            )
        opener = source.pairs.get(end - 1, end) if bare.endswith(")") else end
        dot = source.bare.rfind(".", start, opener)
        if opener >= end or dot < 0:
            return False
        method = source.bare[dot + 1 : opener].strip()
        before = dot - (source.bare[dot - 1] == "?")
        inside = (opener + 1, end - 1)
        if method in _KEEPS_LIST:
            added = method != "concat" or self._list(code, *inside, where, depth + 1)
            return added and self._list(code, start, before, where, depth + 1)
        if method in ("map", "flatMap"):
            name = source.bare[slice(*_trim(source, *inside))]
            if _NAME.fullmatch(name):
                found = self._function(code, name, start)
                return bool(found) and self._answers(*found, where, depth)
            return self._answers(code, *inside, where, depth)
        # Promise.all(list)
        return source.bare[start:opener].strip() == "Promise.all" and self._list(
            code, *inside, where, depth + 1
        )

    def _answers(self, code: _Code, start: int, end: int, where: int, depth: int) -> bool:
        """Is everything that this function returns harmless?"""
        answers = _returned(code.source, start, end)
        return bool(answers) and all(self._value(code, a, b, where, depth + 1) for a, b in answers)

    def _name(
        self, code: _Code, name: str, at: int, where: int, depth: int, as_list: bool = False
    ) -> bool:
        """Is everything that is put into this variable harmless?"""
        found = _declared(code, name, at)
        if not found:
            return False
        code, scope, first = found
        source = code.source
        if (code.path, first) in self.busy:
            return True  # html = html + row: judged by the other values
        self.busy.add((code.path, first))
        follow = self._list if as_list else self._value
        try:
            end = expression_end(source, first, scope[1])
            # TypeScript: const rows: string[] = []
            if not follow(code, first, end, where, depth + 1):
                return False
            uses = re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])")
            for use in islice(uses.finditer(source.bare, *scope), 500):
                after = re.compile(
                    r"\s*(?:\+?=(?![=>])|\.(push|unshift|splice|fill)(\()|(\[[^\]]*\]\s*=(?!=)))"
                ).match(source.bare, use.end())
                if use.end() <= first or not after and not as_list:
                    continue
                if not after:  # another function that gets the list could add something to it
                    if re.compile(r"\s*(?:\?\.|[.\[])").match(source.bare, use.end()):
                        continue
                    if use.start() == at or source.bare.endswith("Promise.all(", 0, use.start()):
                        continue
                    return False
                if after[3] or after[1] in ("splice", "fill"):
                    return False
                if after[1]:
                    opener = after.start(2)
                    parts = split_on(source, opener + 1, source.pairs.get(opener, opener + 1), ",")
                else:
                    parts = [(after.end(), expression_end(source, after.end(), scope[1]))]
                for a, b in parts:
                    judge = self._value if after[1] else follow
                    if not judge(code, a, b, where, depth + 1):
                        return False
            return True
        finally:
            self.busy.discard((code.path, first))

    def _passed_test(self, code: _Code, condition: tuple[int, int]) -> str:
        """HEX.test(color) ? color : "#000": the value that has passed, if the test is strict."""
        text = code.source.code[slice(*condition)].strip()
        match = re.fullmatch(r"([\s\S]+?)\.test\(([\w.]+)\)", text)
        if not match:
            return ""
        pattern = match[1].strip()
        if re.fullmatch(r"[\w$]+", pattern):
            found = _declared(code, pattern, condition[0])
            if not found:
                return ""
            inside, scope, first = found
            end = expression_end(inside.source, first, scope[1])
            pattern = inside.source.code[first:end].strip().rstrip(";")
        return match[2] if _WHOLE_TEXT.fullmatch(pattern) else ""

    def _function(self, code: _Code, name: str, at: int) -> tuple[_Code, int, int] | None:
        """The function with this name, in this repo."""
        found = _declared(code, name, at)
        if found:
            inside, scope, first = found
            again = re.compile(rf"(?<![\w$.]){re.escape(name)}\s*=(?![=>])")
            if len(list(islice(again.finditer(inside.source.bare), 2))) > 1:
                return None  # it can become another function later
            return inside, first, expression_end(inside.source, first, scope[1])
        while code.outer:
            if re.search(rf"(?<![\w$.]){re.escape(name)}\s*(?:,[^()]*)?\)?\s*=>", code.source.bare):
                return None  # a parameter
            code = code.outer
        place = find_declaration(self.repo, code.path, name)
        if not place:
            return None
        path, piece = place
        source = parse(self.repo.files[path])
        if [p.name for p in source.pieces].count(piece.name) > 1:
            return None  # written twice: the last one counts
        return _Code(path, source), piece.start, piece.end

    def _cleans(self, code: _Code, name: str, at: int, where: int, depth: int) -> bool:
        """Does this function escape or clean what it is given?"""
        if where == NEVER:
            return False
        whole = code
        while whole.outer:
            whole = whole.outer
        first, _, method = name.partition(".")
        original, package = whole.source.imports.get(first, ("", ""))
        known = _LIBRARIES.get(package, set())
        if method:
            return method in known
        if original in known:
            return True
        found = self._function(code, name, at)
        return bool(found) and self._escapes(*found, where, depth)

    def _escapes(self, code: _Code, start: int, end: int, where: int, depth: int) -> bool:
        """Does this function escape everything that it returns?"""
        text = code.source.code[start:end]
        if where == TEXT and _BY_BROWSER.search(text):
            return True
        answers = _returned(code.source, start, end)
        return bool(answers) and all(
            self._escaped(code, a, b, where, depth + 1) for a, b in answers
        )

    def _escaped(self, code: _Code, start: int, end: int, where: int, depth: int) -> bool:
        """`String(text).replace(/</g, "&lt;")`, or a harmless text instead."""
        source = code.source
        question = split_on(source, start, end, "?")
        if len(question) == 2 and not source.bare[question[0][1] + 1 :].startswith((".", "?")):
            answers = split_on(source, question[0][1] + 1, end, ":")
            return len(answers) == 2 and all(
                self._escaped(code, a, b, where, depth + 1) for a, b in answers
            )
        if len(split_on(source, start, end, "+")) == 1:
            replaced = _characters_replaced(source, start, end)
            if replaced >= ({"<"} if where == TEXT else {"<", '"'}):
                return True
        return self._value(code, start, end, where, depth + 1)


class _TooMuch(Exception):
    """A hostile file; its findings stay."""


def _where(before: str) -> int:
    """Where in the HTML does a part stand, if this is the text in front of it?"""
    before = before[-3_000:]
    if _IN_SCRIPT.search(before):
        return NEVER
    tag = _IN_TAG.search(before)
    if not tag:
        return TEXT
    if _LINK.search(tag[0]) or not _IN_QUOTES.search(tag[0]):
        return NEVER
    return QUOTED


def _characters_replaced(source: Source, start: int, end: int) -> set[str]:
    """The characters that the .replace(...) calls at the end of this expression replace."""
    found: set[str] = set()
    for match in _REPLACED.finditer(source.code, start, end):
        what = _ONE.match(source.code, match.end())
        opener = source.code.index("(", match.start())
        closer = source.pairs.get(opener)
        if not what or not closer or source.bare[match.start()] != ".":
            continue
        everywhere = "g" in (what["flags"] or "") if what["group"] else "All(" in match[0]
        # What it puts there: &lt; or a function that looks it up. Not the same character again.
        instead = source.code[what.end() : closer]
        if not everywhere or re.match(r"\s*,\s*[\"'`][^&]*?[<\"'][\"'`]", instead):
            continue
        # In brackets of its own, it is about another value: text + other.replace(...)
        if not re.fullmatch(r"(?:\s*\.\s*\w+\s*\()*", _outline(source, closer + 1, end)):
            continue
        found |= set(what["group"] or what[3])
    return found


def _outline(source: Source, start: int, end: int) -> str:
    """The code without what stands between brackets: `.replace(`"""
    parts, at = [], start
    while found := re.compile(r"[(\[{]").search(source.bare, at, end):
        parts.append(source.bare[at : found.end()])
        at = source.pairs.get(found.start(), end) + 1
    return "".join([*parts, source.bare[at:end]]).strip().rstrip(";) \n")


def _returned(source: Source, start: int, end: int) -> list[tuple[int, int]]:
    """What a function gives back: after its `=>`, or after each `return`."""
    bare = source.bare
    arrow = re.compile(
        r"\s*(?:export\s+)?(?:default\s+)?(?:const\s+\w+\s*=\s*)?(?:async\s*)?(?:<[^<>()]*>\s*)?"
        r"(?:\w+|(\())"
    ).match(bare, start, end)
    after = None
    if arrow:
        at = source.pairs.get(arrow.start(1), arrow.end()) + 1 if arrow[1] else arrow.end()
        after = re.compile(r"\s*(?::[^=;{}]{1,80})?=>\s*").match(bare, at, end)
    if after and bare[after.end() : after.end() + 1] != "{":
        return [(after.end(), expression_end(source, after.end(), end))]
    brace = bare.find("{", after.end() if after else _after_parameters(source, start, end), end)
    closer = source.pairs.get(brace, brace)
    found = [
        (match.end(), expression_end(source, match.end(), closer))
        for match in islice(re.compile(r"\breturn\b").finditer(bare, brace, closer), 50)
    ]
    return found if brace >= 0 else []


def _after_parameters(source: Source, start: int, end: int) -> int:
    opener = source.bare.find("(", start, end)
    return source.pairs.get(opener, start) if opener >= 0 else start


def _declared(code: _Code, name: str, at: int) -> tuple[_Code, tuple[int, int], int] | None:
    """Where a variable gets its first value: (the code, the block it lives in, the position).

    None if it can't be told for sure, for example because it is a parameter.
    """
    while True:
        source = code.source
        piece = next((p for p in source.pieces if p.start <= at < p.end), None)
        declaration = re.compile(
            rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=;\n]{{1,100}})?=(?![=>])\s*"
        )
        best = None
        for match in islice(declaration.finditer(source.bare), 200):
            block = _block(source, match.start())
            if block[0] <= at < block[1] and (not best or block[0] > best[0][0]):
                best = block, match.end()
        # Between the two, a function can have a parameter with the same name.
        begin = best[0][0] if best else piece.start if piece else 0
        between = source.bare[begin:at]
        parameter = re.compile(
            rf"(?<![\w$.]){re.escape(name)}\s*=>"
            rf"|\((?:[^()]*[\s,{{\[(.])?{re.escape(name)}\b[^()]*\)\s*(?::[^=;{{}}]{{1,80}})?(?:=>|\{{)"
        )
        if any(_still_open(source, begin + m.start(), at) for m in parameter.finditer(between)):
            return None
        if best:
            return code, best[0], best[1]
        if not code.outer:
            return None
        code, at = code.outer, code.at


def _block(source: Source, at: int) -> tuple[int, int]:
    """The innermost { } around a position, or the whole file."""
    opener = at
    while (opener := source.bare.rfind("{", 0, opener)) >= 0:
        if source.pairs.get(opener, 0) > at:
            return opener, source.pairs[opener]
    return 0, len(source.bare)


def _still_open(source: Source, parameters: int, at: int) -> bool:
    """Does a function whose parameters stand here still go on at this position?"""
    arrow = re.compile(r"[^{;]*?(?:=>\s*|\)\s*(?=\{))").match(source.bare, parameters)
    if not arrow:
        return True
    if source.bare[arrow.end() : arrow.end() + 1] == "{":
        return source.pairs.get(arrow.end(), len(source.bare)) > at
    return expression_end(source, arrow.end(), len(source.bare)) > at
