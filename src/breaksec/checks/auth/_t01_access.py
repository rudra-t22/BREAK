"""Does a piece of server code refuse people who are not allowed? Used by threats 1, 2 and 8.

Looks for `if (<something about the visitor>) <return, throw or redirect>`, and for calls to
helpers. A helper from this repo is read too, so it may have any name. One from a package can
only be judged by its name.
"""

from __future__ import annotations

import re
from enum import IntEnum

from breaksec.checks.auth._t01_code import (
    Source,
    assignments,
    bound_names,
    find_declaration,
    parse,
)
from breaksec.checks.auth._t01_request import Request
from breaksec.models import Repo


class Level(IntEnum):
    NONE = 0
    SIGNED_IN = 1  # any account will do
    ADMIN = 2  # also used when we can't tell: we only report what we can see


# --- Words in a condition ---
_PATHS = re.compile(  # they contain "admin", but say nothing about the visitor
    r"[\"'`]/[^\"'`\n]{0,200}[\"'`]|\b\w{0,30}(?:Route|Path|Page|Url|URL)s?\b"
    r"|!\s?process\.env\.\w+"  # "this setting is missing"
)
_ADMIN_WORD = re.compile(
    r"(?i:admin|permission|superuser|is_?staff|is_?owner|moderator)"
    r"|(?i:\ballow(?:ed)?_?(?:emails?|users?|ids?)\b)|\bcan[A-Z]|\bhas\(\{"
    r"|\.(?:user_?)?[rR]oles?\b|\b[rR]ole\s?[!=]==?|\.email\s?[!=]==?"
    r"|[!=]==?\s?[`\"\w ${]{0,20}process\.env\.(?!NODE_ENV)"
    r"|process\.env\.(?!NODE_ENV)\w+!?\s?[!=]==?"
)
# `const ok = user.role === "admin"` or `const s = await getAdminSession()`
_COMPARES = re.compile(r"[!=]==|\.includes\(|\bhas\(|\b(?!create)\w{0,30}Admin\w{0,30}\(")
_SIGN_IN = re.compile(
    r"\bauth\.getUser\s?\(|\bgetUser\(\s?\)"
    r"|\b(?:getSession|getServerSession|currentUser|getCurrentUser|getToken|getClaims"
    r"|getAuth|jwtVerify|verifyIdToken|validateRequest|validateSession|auth)\s?\("
    r"|\breq(?:uest)?\.auth\b|\bcookies\(\)|\.cookies\.get\("
)
_REFUSES = re.compile(
    r"\b(?:return|throw|redirect|permanentRedirect|notFound|forbidden|unauthorized)\b"
    r"|\.(?:status|redirect)\("
)
_BAD_INPUT = re.compile(r"\b(?:400|405|409|415|422)\b")  # refuses a value, not a person
# The answer itself can also show what the condition was about.
_FORBIDDEN = re.compile(r"(?i)\b403\b|\bforbidden\b")
_NOT_SIGNED_IN = re.compile(r"(?i)\b401\b|\bunauthori[sz]ed\b")

# --- Calls that stop the visitor by themselves ---
_ADMIN_GUARD = re.compile(
    r"(?:require|ensure|assert|check|verify|enforce|authorize|guard|protect|restrict|only|with)"
    r"\w{0,30}(?:Admin|Role|Permission|Access|Staff|Owner)"
)
_ADMIN_WRAPPER = re.compile(
    r"\badmin(?:Only|Action|ActionClient|Procedure|Route|Guard)\b\s?[.(]"
    r"|\bprotect\((?!\s?\))"  # Clerk's auth.protect({ role })
    r"|\bauthorized\s?[:(][^;]{0,300}(?:role|[aA]dmin)"  # next-auth's middleware
)
_SIGN_IN_GUARD = re.compile(
    r"\bprotect\(\s?\)|\bauthorized\s?[:(]|\bauth\s+as\s+(?:middleware|proxy)\b"
)
# From a package. It may check the role as well, so we can't tell.
_UNKNOWN_GUARD = re.compile(
    r"(?:require|ensure|with|protect|enforce|assert|verify)"
    r"(?:Auth|User|Session|Login|SignedIn|LoggedIn)"
)

_IF = re.compile(r"\bif\s?(?=\()")
_CALL = re.compile(r"\b([A-Za-z_]\w{0,80})\s?(?=\()|<([A-Z]\w{0,80})")
_NAME = re.compile(r"(?<![\w.])[A-Za-z_]\w{0,80}")
# A helper such as isAllowed() may only answer yes or no: `return user?.role === "admin"`.
_RETURNS_ROLE = re.compile(r"\breturn\s[^;(){}\n]{0,200}(?:[rR]ole|[aA]dmin)[^;(){}\n]{0,50}[!=]==")
# <Panel /> or <Denied />: `return isAdmin ? ...`
_CHOOSES = re.compile(
    r"\breturn\s*\(?\s*(?:[^;{}<\n?]|\?\.){0,100}(?:\.role|\b[iI]s_?[aA]dmin)\b[^;{}<]{0,60}\?"
)


class Access:
    """Answers `level` for one repo, and remembers the answers."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self._known: dict[tuple[str, int], Level] = {}

    def level(self, path: str, start: int, end: int, depth: int = 0) -> Level:
        """The strictest check in this part of a file."""
        key = (path, start)
        if key not in self._known:
            self._known[key] = Level.NONE  # in case two helpers call each other
            self._known[key] = self._level(path, start, end, depth)
        return self._known[key]

    def _level(self, path: str, start: int, end: int, depth: int) -> Level:
        source = parse(self.repo.files[path])
        text = _PATHS.sub(" ", source.code[start:end])
        if _CHOOSES.search(text) or (depth and _RETURNS_ROLE.search(text)):
            return Level.ADMIN
        values = {
            name: source.code[at : source.statement_end(at, 500)]
            for target, at in assignments(source, start, end)
            for name in bound_names(target)
        }
        found = max(
            self._helpers(path, source, start, end, depth),
            Level.SIGNED_IN if _SIGN_IN_GUARD.search(text) else Level.NONE,
            Level.ADMIN if _ADMIN_WRAPPER.search(text) else Level.NONE,
        )
        request = Request(source, start, end)
        for match in _IF.finditer(source.bare, start, end):
            if found is Level.ADMIN:
                break
            found = max(found, self._condition(source, match.end(), values, request))
        return found

    def _condition(
        self, source: Source, opener: int, values: dict[str, str], request: Request
    ) -> Level:
        """Judge one `if (...)`."""
        closer = source.pairs.get(opener)
        if closer is None:
            return Level.NONE
        body = closer + 1
        while source.bare[body : body + 1].isspace():
            body += 1
        after = source.code[body : min(source.pairs.get(body, body), body + 1000)]
        after = after or source.code[body : source.statement_end(body, 500)]
        if not _REFUSES.search(after) or _BAD_INPUT.search(after):
            return Level.NONE
        about = set(_NAME.findall(source.bare[opener:closer][:1000]))
        if about and about <= request.names | {"typeof", "undefined", "null"}:
            return Level.NONE  # `if (!["admin", "user"].includes(role))` is about the input
        condition = _PATHS.sub(" ", source.code[opener:closer][:1000])
        if _ADMIN_WORD.search(condition):
            return Level.ADMIN
        level = Level.SIGNED_IN if _SIGN_IN.search(condition) else Level.NONE
        for name in _NAME.findall(condition):
            value = _PATHS.sub(" ", values.get(name, ""))
            if _ADMIN_WORD.search(value) and _COMPARES.search(value):
                return Level.ADMIN
            if _SIGN_IN.search(value):
                level = Level.SIGNED_IN
        if level is Level.NONE and _FORBIDDEN.search(after):
            return Level.ADMIN
        if _NOT_SIGNED_IN.search(after):
            return Level.SIGNED_IN
        return level

    def _helpers(self, path: str, source: Source, start: int, end: int, depth: int) -> Level:
        """Judge the functions and components that this code calls."""
        found = Level.NONE
        names = {m[1] or m[2] for m in _CALL.finditer(source.bare, start, end)}
        for name in sorted(names):
            level = Level.NONE
            helper = find_declaration(self.repo, path, name) if depth < 5 else None
            if helper:
                file, piece = helper
                if (file, piece.start) == (path, start):
                    continue  # its own name
                if not parse(self.repo.files[file]).is_client:
                    level = self.level(file, piece.start, piece.end, depth + 1)
            # Trust a name such as requireAdmin, unless we saw that it only checks for an account.
            guard = _ADMIN_GUARD.match(name) or _UNKNOWN_GUARD.match(name)
            found = max(found, Level.ADMIN if guard and level is Level.NONE else level)
        return found
