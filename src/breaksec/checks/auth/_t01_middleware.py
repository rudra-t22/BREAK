"""Threat 1: which addresses does the repo's middleware protect?

The middleware (middleware.ts, or proxy.ts since Next.js 16) runs before a page or route. Its
`matcher` decides for which addresses. Inside, an `if` on the address often decides again.
"""

from __future__ import annotations

import re

from breaksec.checks.auth._app_kind import WAY_IN
from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import Source, parse
from breaksec.doors._js_code import ifs, own_text

_MATCHER = re.compile(r"\bmatcher\s*:")
_TEXT = re.compile(r"[\"'`](/[^\"'`\n]{0,300})[\"'`]")
_STARTS_WITH = re.compile(r"(?<!!)\b[\w.]{1,60}\.startsWith\(\s*[\"'`](/[^\"'`\n]{1,200})")
_LITERAL = re.compile(r"[^:(*?+{\\]*")


def matcher_covers(matcher: str, url: str) -> bool | None:
    """Does a middleware's matcher include this address? None if we can't tell.

    We never run the repo's own pattern, because a hostile one can take forever.
    """
    if matcher.startswith("/((?!"):  # everything except...
        excluded = matcher[5:].split(")")[0].split("|")
        return not any(url[1:].startswith(e) for e in excluded if e and re.fullmatch(r"[\w/-]+", e))
    prefix = _LITERAL.match(matcher)[0]
    rest = matcher[len(prefix) :]
    if not rest:
        return url == (prefix.rstrip("/") or "/")
    if re.fullmatch(r":\w+\*|\(\.\*\)|:\w+\(\.\*\)", rest):  # any number of folders
        same = url == prefix.rstrip("/") and rest != "(.*)"
        return same or url.startswith(prefix)
    if re.fullmatch(r":\w+\+?", rest):
        tail = url.removeprefix(prefix)
        return url.startswith(prefix) and tail != "" and (rest.endswith("+") or "/" not in tail)
    return None


def _address(inside: str) -> str:
    """The URL of a file in app/ or pages/: "(shop)/admin/page.tsx" -> "/admin"."""
    folders = inside.split("/")
    file = folders.pop().split(".")[0]
    if file not in ("page", "route", "index"):
        folders.append(file)
    return "/" + "/".join(f for f in folders if not f.startswith(("(", "@")))


def _only_answers(source: Source) -> set[str]:
    """The addresses that only decide how the middleware says no.

    if (pathname.startsWith("/api/")) return NextResponse.json({ error: "Forbidden" }, 403);
    return NextResponse.redirect(loginPage);
    """
    found = set()
    for condition, body, _ in ifs(source, 0, len(source.code)):
        text = source.code[slice(*condition)].strip()
        area = _STARTS_WITH.match(text)
        if not area or text[area.end() :].strip("\"'`) "):
            continue
        refuses = re.search(r"\b40[13]\b", own_text(source, body))
        if refuses and not re.search(r"\bnext\(", source.bare[body[0] :]):
            found.add(area[1])
    return found


def middleware_level(access: Access, project: str, inside: str) -> Level:
    """The check that the project's middleware does for one file in app/ or pages/."""
    names = ("middleware.ts", "middleware.js", "proxy.ts", "proxy.js")
    paths = [project + folder + name for folder in ("", "src/") for name in names]
    path = next((path for path in paths if path in access.repo.files), None)
    if path is None:
        return Level.NONE
    source = parse(access.repo.files[path])
    level = access.level(path, 0, len(source.code))
    url = _address(inside)
    urls = {url, re.sub(r"^/\[[^/]*\]", "", url) or "/"}  # [locale]/admin is /en/admin
    config = _MATCHER.search(source.code)
    code = source.code
    if config:
        end = source.statement_end(config.end(), 5000)
        covers = [
            matcher_covers(m, u) for m in _TEXT.findall(code[config.end() : end]) for u in urls
        ]
        if covers and True not in covers:
            return Level.UNCLEAR if None in covers and level else Level.NONE
        code = code[: config.start()] + code[end:]
    # It runs, but `if (pathname.startsWith("/admin"))` leaves out /api/admin.
    areas = [t for t in _TEXT.findall(code) if "admin" in t.lower() and not WAY_IN.search(t)]
    areas = areas or [
        area for area in _STARTS_WITH.findall(code) if area not in _only_answers(source)
    ]
    starts = [_LITERAL.match(area)[0].rstrip("/") for area in areas]
    if ".includes(" in code:  # pathname.includes("/admin")
        covered = any(start and start in u for start in starts for u in urls)
    else:
        covered = any(u.startswith(start) for start in starts for u in urls)
    return level if covered or not starts else Level.NONE
