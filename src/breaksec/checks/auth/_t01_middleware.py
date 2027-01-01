"""Threat 1: which addresses does the repo's middleware protect?

The middleware (middleware.ts, or proxy.ts since Next.js 16) runs before a page or route. Its
`matcher` decides for which addresses. Inside, an `if` on the address often decides again.
"""

from __future__ import annotations

import re

from breaksec.checks.auth._app_kind import WAY_IN
from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import Source, parse
from breaksec.checks.auth._t01_seen import maybe_in_middleware

_MATCHER = re.compile(r"\bmatcher\s*:")
_TEXT = re.compile(r"[\"'`](/[^\"'`\n]{0,300})[\"'`]")
_STARTS_WITH = re.compile(r"(?<!!)\b[\w.]{1,60}\.startsWith\(\s*[\"'`](/[^\"'`\n]{1,200})")
# pathname.includes("/admin"), and not owners.includes(user.email)
_INCLUDES = re.compile(r"(?:pathname|url)\.includes\(|\.includes\(\s*[\"'`]/")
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


def _file(access: Access, project: str) -> str | None:
    names = ("middleware.ts", "middleware.js", "proxy.ts", "proxy.js")
    paths = [project + folder + name for folder in ("", "src/") for name in names]
    return next((path for path in paths if path in access.repo.files), None)


def _urls(inside: str) -> set[str]:
    url = _address(inside)
    return {url, re.sub(r"^/\[[^/]*\]", "", url) or "/"}  # [locale]/admin is /en/admin


def _matched(source: Source, urls: set[str]) -> tuple[list[bool | None], str]:
    """Whether each address in the `matcher` includes one of these URLs, and the other code. Without
    a matcher, the middleware runs everywhere."""
    config, code = _MATCHER.search(source.code), source.code
    if not config:
        return [True], code
    end = source.statement_end(config.end(), 5000)
    texts = _TEXT.findall(code[config.end() : end])
    return [matcher_covers(m, u) for m in texts for u in urls], code[: config.start()] + code[end:]


def _asked(code: str, urls: set[str]) -> bool | None:
    """Do the addresses in the middleware's code include one of these URLs? None if it has none.

    The middleware runs, but `if (pathname.startsWith("/admin"))` leaves out /api/admin.
    """
    areas = [t for t in _TEXT.findall(code) if "admin" in t.lower() and not WAY_IN.search(t)]
    areas = areas or _STARTS_WITH.findall(code)
    starts = [_LITERAL.match(area)[0].rstrip("/") for area in areas]
    if not starts:
        return None
    if _INCLUDES.search(code):
        return any(start and start in u for start in starts for u in urls)
    return any(u.startswith(start) for start in starts for u in urls)


def maybe_checked(access: Access, project: str, inside: str) -> str:
    """A sentence for a finding of threat 1, if the middleware may do what BREAK missed."""
    path, urls = _file(access, project), _urls(inside)
    if path is None:
        return ""
    source = parse(access.repo.files[path])
    covers, code = _matched(source, urls)
    if True not in covers:
        return ""
    asked = _asked(code, urls)
    if asked is None:  # no address that we can read: does it look at one at all?
        asked = not re.search(r"\bpathname\b", code)
    return maybe_in_middleware(
        source, access.level(path, 0, len(source.code)) is Level.ADMIN, asked
    )


def middleware_level(access: Access, project: str, inside: str) -> Level:
    """The check that the project's middleware does for one file in app/ or pages/."""
    path = _file(access, project)
    if path is None:
        return Level.NONE
    source = parse(access.repo.files[path])
    level = access.level(path, 0, len(source.code))
    urls = _urls(inside)
    covers, code = _matched(source, urls)
    if covers and True not in covers:
        return Level.UNCLEAR if None in covers and level else Level.NONE
    return Level.NONE if _asked(code, urls) is False else level
