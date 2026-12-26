"""Threat 1: which addresses does the repo's middleware protect?

The middleware (middleware.ts, or proxy.ts since Next.js 16) runs before a page or route. Its
`matcher` decides for which addresses. Inside, an `if` on the address often decides again.
"""

from __future__ import annotations

import re

from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import parse

# The way in must be open to everyone.
WAY_IN = re.compile(
    r"(?:^|/|-)(?:log-?in|log-?out|sign-?in|sign-?out|sign-?up|register|auth|unauthori[sz]ed"
    r"|forbidden|denied|(?:forgot|reset)-password)(?=/|\.|$)",
    re.IGNORECASE,
)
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


def middleware_level(access: Access, project: str, url: str) -> tuple[Level, bool]:
    """(the check that the middleware does for this address, whether we are sure)"""
    repo = access.repo
    # A page below [locale] has an address such as /en/admin.
    urls = {url, re.sub(r"^/\[[^/]*\]", "", url) or "/"}
    for folder in (project, project + "src/"):
        for name in ("middleware.ts", "middleware.js", "proxy.ts", "proxy.js"):
            path = folder + name
            if path not in repo.files:
                continue
            source = parse(repo.files[path])
            level = access.level(path, 0, len(source.code))
            config = _MATCHER.search(source.code)
            end = source.statement_end(config.end(), 5000) if config else 0
            matchers = _TEXT.findall(source.code[config.end() : end]) if config else []
            code = source.code[: config.start()] + source.code[end:] if config else source.code
            covers = [matcher_covers(m, u) for m in matchers for u in urls]
            if matchers and True not in covers:
                return (level, False) if None in covers else (Level.NONE, True)
            # It runs, but `if (pathname.startsWith("/admin"))` leaves out /api/admin.
            areas = [
                t for t in _TEXT.findall(code) if "admin" in t.lower() and not WAY_IN.search(t)
            ]
            areas = areas or _STARTS_WITH.findall(code)
            starts = tuple(_LITERAL.match(a)[0].rstrip("/") for a in areas)
            if ".includes(" in code:  # pathname.includes("/admin")
                inside = any(s and s in u for s in starts for u in urls)
            else:
                inside = any(u.startswith(starts) for u in urls)
            return (level if inside or not starts else Level.NONE), True
    return Level.NONE, True
