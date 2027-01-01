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
from breaksec.checks.auth._t01_code import Source, find_declaration, parse
from breaksec.doors._js_code import ifs, leaves
from breaksec.models import Repo

Place = tuple[str, int, int]  # file, start, end

# supabase.rpc("is_admin"), rpc("has_role", { _role: "admin" })
_ASKS = re.compile(
    r"\.rpc\(\s*[\"'](?:(?:is|am_?i|check)_?(?:\w{1,20}_)?(?:admin|staff|moderator)"
    r"|(?:has|is|check)_\w{0,20}(?:role|permission))"
)
_ASKS_TEXT = (
    " BREAK saw that this code seems to ask the database who is an admin. This is fine if it asks "
    "about the person who is logged in (not about an id or e-mail address from the request) and "
    "stops everybody else."
)
# const owners = (process.env.OWNER_EMAILS ?? "").split(","); if (!owners.includes(email)) return
_LIST = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,80})[^=;\n]{0,80}=(?![=>])[^;\n]{0,80}?"
    r"\bprocess\.env\.\w{0,30}(?:OWNER|ADMIN|STAFF)\w{0,10}_(?:EMAIL|ID|USER)S?\b"
    r"[^;\n]{0,80}?\.split\("
)
_SETTING_TEXT = (
    " BREAK saw that this code seems to let only people in whom your settings name. This is fine "
    "if it looks at the person who is logged in (not at an id or e-mail address from the request) "
    "before it does anything else, and also stops everybody if the setting is missing."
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
# if (pathname.startsWith("/api/")) return NextResponse.json({ error }, { status: 403 });
# return NextResponse.redirect(...) for all the others
_REFUSES_ALL = re.compile(
    r"\.startsWith\(\s*[\"'`]/api/?[\"'`]\s*\)\s*\)\s*\{?\s*return\b[^;]{0,200}\b40[13]\b"
    r"[\s;)}]{0,200}return\s+\w{0,20}Response\.(?:redirect|rewrite)\("
)
_MIDDLEWARE_TEXT = (
    " Your middleware seems to ask who is an admin, but BREAK isn't sure that it does so for this "
    "address. Check that it also stops visitors here."
)
_CALLED = re.compile(r"(?<![.\w])(\w{1,80})\(")


def _with_helpers(repo: Repo, places: list[Place]) -> Iterator[tuple[Source, int, int]]:
    """The code in these places, and in the functions of this repo that they call."""
    for path, start, end in places:
        source = parse(repo.files[path])
        yield source, start, end
        for name in sorted({m[1] for m in islice(_CALLED.finditer(source.bare, start, end), 200)}):
            if helper := find_declaration(repo, path, name):
                file, piece = helper
                yield parse(repo.files[file]), piece.start, piece.end


def _stops_others(source: Source, start: int, end: int) -> bool:
    """Does an `if` here stop everybody who isn't in a list from the settings? Only using such a
    setting, for example to send an e-mail to the admin, protects nothing."""
    lists = {match[1] for match in islice(_LIST.finditer(source.code, start, end), 20)}
    if not lists:
        return False
    names = "|".join(sorted(lists))
    refuses = re.compile(rf"!\s*\(?\s*(?:{names})\b[^;]{{0,60}}?\.(?:includes|has|some)\(")
    return any(
        refuses.search(source.code, *condition) and leaves(source, body)
        for condition, body, _ in ifs(source, start, end)
    )


@lru_cache(maxsize=10_000)  # many routes can call the same function
def _signs(source: Source, start: int, end: int) -> frozenset[str]:
    code, bare = source.code[start:end], source.bare[start:end]
    signs = {
        "asks": _ASKS.search(code),
        "stops others": _stops_others(source, start, end),
        "yes or no": _YES_OR_NO.search(code),
        "about admins": _ABOUT_ADMINS.search(bare),
        "list": _GIVES_A_LIST.search(bare),
    }
    return frozenset(name for name, found in signs.items() if found)


def maybe_fine(repo: Repo, places: list[Place], is_page: bool) -> str:
    """One more sentence for the finding about this code, or ""."""
    found: set[str] = set().union(*(_signs(*code) for code in _with_helpers(repo, places)))
    if "asks" in found:
        return _ASKS_TEXT
    if "stops others" in found:
        return _SETTING_TEXT
    if is_page or not {"about admins", "yes or no"} <= found or "list" in found:
        return ""
    changes = any(first_change(parse(repo.files[p]), a, b) != b for p, a, b in places)
    return "" if changes else _YES_OR_NO_TEXT


def maybe_in_middleware(source: Source, asks_for_admin: bool, checks_this: bool) -> str:
    """The same for a page or route that the middleware runs for. `checks_this`: do the addresses
    in the middleware's own code include this one?"""
    found = asks_for_admin and _REFUSES_ALL.search(source.code)
    if checks_this:
        found = found or {"asks", "stops others"} & _signs(source, 0, len(source.code))
    return _MIDDLEWARE_TEXT if found else ""
