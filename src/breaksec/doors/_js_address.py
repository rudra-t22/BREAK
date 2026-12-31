"""Does a check in JavaScript count for this address?

A login for a whole app often starts with a list of public addresses:

    if (PUBLIC.some((pattern) => pattern.test(req.path))) return next();

BREAK never runs a pattern of the scanned repo, because a hostile one can take forever. It reads
the simple ones itself, step by step and with a limit. The answer is True, False or None: not sure.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from breaksec.checks.auth._t01_middleware import matcher_covers


class Visit(NamedTuple):
    """The door that somebody wants to open, for middleware that looks at the address."""

    url: str = ""
    seen: str | None = None  # Express: what req.path is here, inside a mounted router
    method: str = ""  # "" if BREAK doesn't know it
    next: bool = False  # middleware.ts of Next.js
    plain: bool = False  # somebody who writes the address the ordinary way: /login, not /LOGIN


class Entry(NamedTuple):
    """One address in a rule, as a pattern: "/login" is ^/login$"""

    pattern: str
    flags: str = ""


_TEXT = re.compile(r"\"([^\"\\\n]{0,200})\"|'([^'\\\n]{0,200})'|`([^`\\\n$]{0,200})`")
_PATTERN = re.compile(  # /^\/public/i
    r"/(?![*/])((?:\\[^\n]|\[(?:\\[^\n]|[^\]\\\n]){0,200}\]|[^/\\\n\[]){1,300})/([a-z]{0,5})"
)
_PARAMETER = re.compile(r":\w+(?:\([^()]*\))?(?:[?*+](?!\*))?|\[[^\]/]*\]|\*")
# These stand for what the visitor chooses: one part, such as :id, or all the rest, for a *
_ANY, _REST = "\0", "\1"
_QUERY = "?*"  # behind the address in req.url: ?a=1, or whatever the visitor writes there
_MAX_STEPS = 20_000  # for one pattern and one address
_MAX_ALL_STEPS = 1_500_000  # for a whole repo


def text_in(code: str) -> str | None:
    """The text between the quotes, if this is one text and nothing else"""
    found = _TEXT.fullmatch(code.strip())
    return next(part for part in found.groups() if part is not None) if found else None


def pattern_in(code: str) -> Entry | None:
    """The pattern, if this is one regular expression and nothing else"""
    found = _PATTERN.fullmatch(code.strip())
    return Entry(*found.groups()) if found else None


def _matters(url: str) -> bool:
    """Does something follow the part the visitor chooses, as in "/:shop/orders"? In "/notes/:id"
    a fixed word instead of the id only opens a note with that id."""
    return bool(_PARAMETER.search(url.rstrip("/").rpartition("/")[0])) or "*" in url


def starts_with(url: str, start: str) -> bool | None:
    """Do all addresses of this route start with this text? None: that depends on the visitor."""
    fixed = _PARAMETER.split(url, maxsplit=1)[0]
    if fixed.startswith(start):
        return True
    return None if start.startswith(fixed) and _matters(url) else False


def equals(url: str, text: str) -> bool | None:
    """Is this the address of the route? The text can have parameters or a * too."""
    if (text.rstrip("/") or "/") == (url.rstrip("/") or "/"):
        return True
    if re.fullmatch(r"[^:*]*/\*\*?", text):  # /open/*
        return starts_with(url, text.rstrip("*"))
    if "*" in text or ":" in text:
        return matcher_covers(text, url)
    ours, theirs = url.strip("/").split("/"), text.strip("/").split("/")
    same = zip(ours, theirs, strict=False)
    fits = len(ours) == len(theirs) and all(a == b or _PARAMETER.search(a) for a, b in same)
    return None if _matters(url) and (fits or "*" in url) else False


def together(answers: list[bool | None]) -> bool | None:
    """Is one of these true?"""
    if True in answers:
        return True
    return None if None in answers else False


class Reader:
    """Compares addresses with the patterns of one repo, and stops when it becomes too much work."""

    def __init__(self) -> None:
        self.steps = 0

    def fits(self, pattern: str, flags: str, url: str, query: bool = False) -> bool | None:
        """Does this regular expression match the address? None: not sure, or too difficult.
        `query`: the visitor can write anything behind it, as in /crates?a=/public"""
        if set(flags) - set("ius"):  # with "g", the same test can say yes and then no
            return None
        if "i" in flags:
            if re.search(r"\\[A-Z]", pattern):  # \D would become \d
                return None
            pattern, url = pattern.lower(), url.lower()
        if self.steps > _MAX_ALL_STEPS:
            return None
        reading = _Pattern(url, query)
        try:
            return reading.search(pattern)
        except _TooDifficult:
            return None
        finally:
            self.steps += reading.steps

    def covers(self, entry: Entry, urls: list[str], query: bool = False) -> bool | None:
        """Does this rule count for the address, however the visitor writes it?"""
        start = _FIXED_START.match(entry.pattern)  # quick: most addresses begin with other letters
        if start and "|" not in entry.pattern:
            text = re.sub(r"\\(.)", r"\1", start[1]).lower()
            fixed = _PARAMETER.split(urls[0], maxsplit=1)[0].lower()
            if text[: len(fixed)] != fixed[: len(text)]:
                return False
        found = {self.fits(*entry, url) for url in urls}
        if query:
            found.add(self.fits(*entry, urls[0], True))
        return found.pop() if len(found) == 1 else None


# The letters at the start of ^\/admin\/. The last one can belong to a sign such as * or ?
_FIXED_START = re.compile(r"\^((?:\\?/|[\w-](?![*+?{]))+)")


_LETTER = re.compile(rf"{_PARAMETER.pattern}|[a-zA-Z]")


def spellings(url: str, ignores_case: bool, decodes: bool) -> list[str]:
    """Other ways to write an address that open the same door. The ordinary one comes first.

    Express ignores upper and lower case, and a "/" at the end. Fastify and Hono read /%61dmin as
    /admin, but request.url still has the %61.
    """
    found = [url]
    if ignores_case:
        found += [url.upper(), url.lower(), url.title(), url.rstrip("/") + "/"]
    if decodes:
        found.append(_LETTER.sub(lambda m: m[0] if len(m[0]) > 1 else f"%{ord(m[0]):x}", url))
    return list(dict.fromkeys(found))


class _TooDifficult(Exception):
    pass


class _Pattern:
    """Matches one pattern: which places in the address can we be at after each of its parts?"""

    def __init__(self, url: str, query: bool = False) -> None:
        self.matters = _matters(url)
        url += _QUERY * query
        self.url = _PARAMETER.sub(lambda m: _REST if "*" in m[0] else _ANY, url)
        self.steps = 0
        self.maybe = False  # it depends on a value that the visitor chooses

    def search(self, pattern: str) -> bool | None:
        self.text, self.at = pattern, 0
        # /\.css$/ also fits /notes/5.css, and many apps read the 5 in it
        self.matters |= not pattern.startswith("^")
        ends = self._choice(set(range(len(self.url) + 1)))
        if self.at < len(self.text):  # a ")" too many
            raise _TooDifficult
        return True if ends else None if self.maybe else False

    def _choice(self, places: set[int], depth: int = 0) -> set[int]:
        """a|b|c, up to the end or the next ")" """
        found, now = set(), set(places)
        while self.at < len(self.text) and self.text[self.at] != ")":
            if self.text[self.at] == "|":
                self.at += 1
                found, now = found | now, set(places)
            else:
                now = self._part(now, depth)
        return found | now

    def _part(self, places: set[int], depth: int) -> set[int]:
        """One sign or one group, with the * + or ? behind it"""
        start = self.at
        after = self._once(places, depth)
        end = self.at
        sign = self.text[end : end + 1]
        if sign == "{" or depth > 3:
            raise _TooDifficult
        if sign not in ("*", "+", "?") or not sign:
            return after
        found = after | places if sign in "*?" else set(after)
        while sign in "*+" and after:  # once more, from the places that are new
            self.at = start
            after = self._once(after, depth) - found
            found |= after
        self.at = end + 1
        self.at += self.text[self.at : self.at + 1] == "?"  # .*? finds the same addresses
        return found

    def _once(self, places: set[int], depth: int) -> set[int]:
        self.steps += len(places) + 1
        if self.steps > _MAX_STEPS:
            raise _TooDifficult
        sign, url = self.text[self.at], self.url
        self.at += 1
        if sign == "^":
            return places & {0}
        if sign == "$":
            return places & {len(url)}
        if sign == "(":
            if self.text.startswith("?", self.at):
                if not self.text.startswith("?:", self.at):  # (?!...) looks ahead
                    raise _TooDifficult
                self.at += 2
            found = self._choice(places, depth + 1)
            if self.text[self.at : self.at + 1] != ")":
                raise _TooDifficult
            self.at += 1
            return found
        if sign in "*+?{":
            raise _TooDifficult
        allowed, chosen = self._signs(sign)
        found = set()
        for place in places:
            here = url[place : place + 1]
            if here in (_ANY, _REST) and here:
                if here == _ANY and allowed == "/":  # one part of an address has no "/"
                    continue
                if here in chosen:
                    found.add(place + 1)
                else:  # a fixed letter instead of :id opens only that one thing
                    self.maybe |= self.matters or here == _REST or allowed != re.escape(sign)
            elif here and re.fullmatch(allowed, here):
                found.add(place + 1)
        return found

    def _signs(self, sign: str) -> tuple[str, str]:
        """(which signs fit here, as a pattern of our own; which chosen parts always fit)"""
        if sign == ".":
            return r".", _ANY + _REST
        if sign == "[":
            found = re.compile(r"\^?(?:\\[/.\-\w]|[\w/.\-~%+ ])+\]").match(self.text, self.at)
            if not found or re.search(r"\\[a-ce-rt-vx-z0-9]", found[0]):
                raise _TooDifficult
            self.at = found.end()
            try:
                re.compile(f"[{found[0]}")
            except re.error:
                raise _TooDifficult from None
            return f"[{found[0]}", _ANY if re.fullmatch(r"\^\\?/\]", found[0]) else ""
        if sign == "\\":
            sign = self.text[self.at : self.at + 1]
            self.at += 1
            if sign in ("w", "d", "s"):
                return f"\\{sign}", ""
            if not sign or sign.isalnum():  # \b, \1
                raise _TooDifficult
        return re.escape(sign), ""
