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


_TEXT = re.compile(r"[\"'`](?:([A-Z]{3,7}) )?(/[^\"'`\n]{0,200})[\"'`]")
_PATTERN = re.compile(  # /^\/public/i
    r"(?<![\w)\]/*<\"'`])/(?![*/])((?:\\[^\n]|\[(?:\\[^\n]|[^\]\\\n]){0,200}\]|[^/\\\n\[]){1,300})/([a-z]{0,5})"
)
_PARAMETER = re.compile(r":\w+(?:\([^()]*\))?[?*+]?|\[[^\]/]*\]|\*")
# These stand for what the visitor chooses: one part, such as :id, or all the rest, for a *
_ANY, _REST = "\0", "\1"
_MAX_STEPS = 20_000


def texts_in(code: str) -> list[tuple[str, str]]:
    """(method or "", address) of each address in this code"""
    return _TEXT.findall(_PATTERN.sub(" ", code))  # the "/" in a pattern is no address


def patterns_in(code: str) -> list[tuple[str, str]]:
    """(pattern, its flags) of each regular expression in this code"""
    return _PATTERN.findall(code)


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


def fits(pattern: str, flags: str, url: str) -> bool | None:
    """Does this regular expression match the address? None: not sure, or too difficult."""
    if "i" in flags:
        if re.search(r"\\[A-Z]", pattern):  # \D would become \d
            return None
        pattern, url = pattern.lower(), url.lower()
    try:
        return _Pattern(url).search(pattern)
    except _TooDifficult:
        return None


class _TooDifficult(Exception):
    pass


class _Pattern:
    """Matches one pattern: which places in the address can we be at after each of its parts?"""

    def __init__(self, url: str) -> None:
        self.matters = _matters(url)
        self.url = _PARAMETER.sub(lambda m: _REST if "*" in m[0] else _ANY, url)
        self.steps = 0
        self.maybe = False  # it depends on a value that the visitor chooses

    def search(self, pattern: str) -> bool | None:
        self.text, self.at = pattern, 0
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
                if here in chosen:
                    found.add(place + 1)
                else:  # a fixed letter instead of :id opens only that one thing
                    self.maybe |= self.matters or allowed != re.escape(sign)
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
