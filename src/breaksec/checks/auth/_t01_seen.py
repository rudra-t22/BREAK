"""What BREAK saw that may make a finding of threat 1 a false alarm.

It never hides the finding. It adds one sentence that says what to look at, and "sure" becomes
"please check". So a few simple patterns are enough here: if one of them is wrong, the mistake is
still reported.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from itertools import islice

from breaksec.checks.auth._t01_access import first_change
from breaksec.checks.auth._t01_code import find_declaration, parse
from breaksec.models import Repo

Place = tuple[str, int, int]  # file, start, end

# supabase.rpc("is_admin"), rpc("has_role", { _role: "admin" }), process.env.OWNER_EMAILS
_ASKS = re.compile(
    r"\.rpc\(\s*[\"'](?:(?:is|am_?i|check)_?(?:\w{1,20}_)?(?:admin|staff|moderator)"
    r"|(?:has|is|check)_\w{0,20}(?:role|permission))"
    r"|process\.env\.\w{0,30}(?:OWNER|ADMIN|STAFF)\w{0,10}_(?:EMAIL|ID|USER)S?\b"
)
_ASKS_TEXT = (
    " BREAK saw that this code asks the database who is an admin, or reads a list of people from "
    "your settings. This is fine if it asks about the person who is logged in (not about an id or "
    "e-mail address from the request) and stops everybody else, also if the setting is missing."
)
# isAdmin: Boolean(row), return me.role === "ADMIN"
_ABOUT_ADMINS = re.compile(
    r"(?i)\b(?:am_?i|is|has|check)_?\w{0,20}(?:admin|staff|role)\w{0,10}\s*[:=(]|\badmin\s*[:}]"
)
_YES_OR_NO = re.compile(r"(?i)\bBoolean\(|!!|[!=]==\s*[\"']\w{0,20}(?:admin|staff|owner)")
_GIVES_A_LIST = re.compile(r"\b(?:findMany|findAll|map|all|list)\(")
_YES_OR_NO_TEXT = (
    " It seems to only tell visitors whether they are an admin themselves. If it shows nothing "
    "else and changes nothing, this is fine."
)
# if (pathname.startsWith("/api/")) return NextResponse.json({ error }, { status: 403 })
_REFUSES_API = re.compile(
    r"\.startsWith\(\s*[\"'`]/api/?[\"'`]\s*\)\s*\)\s*\{?\s*return\b[^;]{0,200}\b40[13]\b"
)
_MIDDLEWARE_TEXT = (
    " Your middleware does ask who is an admin, but BREAK isn't sure that it does so for this "
    "address. Check that it also stops visitors here."
)
_CALLED = re.compile(r"(?<![.\w])(\w{1,80})\(")


def _with_helpers(repo: Repo, places: list[Place]) -> Iterator[tuple[str, str]]:
    """The code in these places, and in the functions of this repo that they call: with texts, and
    without them."""
    for path, start, end in places:
        source = parse(repo.files[path])
        yield source.code[start:end], source.bare[start:end]
        for name in sorted({m[1] for m in islice(_CALLED.finditer(source.bare, start, end), 200)}):
            if helper := find_declaration(repo, path, name):
                file, piece = helper
                other, span = parse(repo.files[file]), slice(piece.start, piece.end)
                yield other.code[span], other.bare[span]


@lru_cache(maxsize=10_000)  # many routes can call the same function
def _signs(code: str, bare: str) -> frozenset[str]:
    signs = {
        "asks": _ASKS.search(code),
        "yes or no": _YES_OR_NO.search(code),
        "about admins": _ABOUT_ADMINS.search(bare),
        "list": _GIVES_A_LIST.search(bare),
    }
    return frozenset(name for name, found in signs.items() if found)


def maybe_fine(repo: Repo, places: list[Place], is_page: bool) -> str:
    """One more sentence for the finding about this code, or ""."""
    found: set[str] = set().union(*(_signs(*text) for text in _with_helpers(repo, places)))
    if "asks" in found:
        return _ASKS_TEXT
    if is_page or not {"about admins", "yes or no"} <= found or "list" in found:
        return ""
    changes = any(first_change(parse(repo.files[p]), a, b) != b for p, a, b in places)
    return "" if changes else _YES_OR_NO_TEXT


def maybe_in_middleware(code: str, asks_for_admin: bool) -> str:
    """The same for a page or route that the middleware runs for."""
    found = asks_for_admin and _REFUSES_API.search(code) or _ASKS.search(code)
    return _MIDDLEWARE_TEXT if found else ""
