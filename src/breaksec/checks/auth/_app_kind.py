"""Which kind of app does a file belong to, and does its code run in the browser?

In a Next.js app a page can check the visitor on the server. In a Vite app every page runs in
the browser, where the visitor can change anything. TanStack Start is in between: only server
functions and server routes stay on the server.
"""

from __future__ import annotations

import json
import re
from enum import Enum
from functools import lru_cache
from pathlib import PurePosixPath

from breaksec.checks.secrets._per_repo import once_per_repo
from breaksec.models import Repo


class Kind(Enum):
    OTHER = "Next.js, or we can't tell"
    START = "TanStack Start"
    BROWSER = "Vite or Create React App"


# Frameworks that can run a page on a server, although most of them use Vite too.
_SERVER_FRAMEWORKS = ("next", "nuxt", "astro", "@remix-run/", "@react-router/dev", "@sveltejs/kit")
_SERVER_FOLDERS = {"api", "server", "supabase", "netlify", "functions", "backend"}
# Code that stays on the server in TanStack Start
SERVER_CODE = re.compile(r"\bcreate(?:ServerFn|Middleware)\s?[(<]|\bhandlers\s?:")

_ADMIN_FOLDER = re.compile(
    r"(?i)(?:^|/)\(?(?:[a-z]+[-_])?(?:admin|administrator|superadmin|backoffice|back-office)"
    r"(?:[-_][a-z]+)?\)?(?=/|\.\w+$)"
)
# <project>/app/... or <project>/src/app/..., and the same for pages/.
ROUTE = re.compile(r"^((?:[^/]+/)*?)(?:src/)?(app|pages)/(.+)$")
# The way in must be open to everyone.
WAY_IN = re.compile(
    r"(?:^|/|-)(?:log-?in|log-?out|sign-?in|sign-?out|sign-?up|register|auth|unauthori[sz]ed"
    r"|forbidden|denied|(?:forgot|reset)-password)(?=/|\.|$)",
    re.IGNORECASE,
)
_ADMIN_FILE = re.compile(r"(?:^|/)(?:Admin[A-Z]\w{0,80}|[A-Z]\w{0,80}Admin)\.\w+$")
WAY_IN_NAME = re.compile(r"(?i)log_?(?:in|out)|sign_?(?:in|out|up)")


# Many apps have no "admin" but an area for staff. The word alone proves little: /staff can also
# show the team to everyone. So the code must know that role too: is_staff, requireStaff,
# role === "staff". The start of a word is enough: "moderat" is in moderator and moderation.
_STAFF = "staff|operator|moderat|manage|employee|crew|office"
_STAFF_AREA = re.compile(rf"(?i)({_STAFF})(?:s|r|rs|or|ors|ion|ment)?$")
_KNOWS_STAFF = re.compile(
    rf"(?i)(?:is|require|ensure|assert|check|only|must_?be)_?({_STAFF})(?!d)"
    rf"|role[\"'\])?]{{0,3}}\s?(?:[!=]==?|,|\bin\b|=)\s?[(\[]?\s?[\"']({_STAFF})"
)
# What can stand before it in an address: /api/v1/staff, /[locale]/staff, (group)/staff
_BEFORE_AREA = re.compile(r"api|v\d|app|_\w+|\(.*\)|\[(?:locale|lang)\]|dashboard", re.IGNORECASE)


@lru_cache(maxsize=4)
def _staff_roles(texts: tuple[str, ...]) -> frozenset[str]:
    found = (match for text in texts for match in _KNOWS_STAFF.finditer(text))
    return frozenset((match[1] or match[2]).lower() for match in found)


def is_staff_area(repo: Repo, address: str) -> bool:
    """Is this the address (or the path below app/) of an area for the app's own staff?"""
    for part in re.split(r"[/.]", address.strip("/")):
        area = _STAFF_AREA.match(part.strip("()"))
        if area:
            endings = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".sql")
            texts = tuple(text for path, text in repo.files.items() if path.endswith(endings))
            return not WAY_IN.search(address) and area[1].lower() in _staff_roles(texts)
        if not _BEFORE_AREA.fullmatch(part):
            break
    return False


def is_admin_path(path: str) -> bool:
    route = ROUTE.match(path)
    inside = route[3] if route else path
    return bool(_ADMIN_FOLDER.search(inside)) and not WAY_IN.search(inside)


def is_admin_file(path: str, kind: Kind) -> bool:
    """The same, with the file names of Vite apps (AdminUsers.tsx) and TanStack routes."""
    if kind is Kind.OTHER:
        return is_admin_path(path)
    folder, _, name = path.rpartition("/")
    if kind is Kind.START:  # routes/_authed/admin.users.tsx means /admin/users
        stem, _, ending = name.rpartition(".")
        path = f"{folder}/{stem.replace('.', '/')}.{ending}".replace("/_", "/")
    named = _ADMIN_FILE.search(path) and not WAY_IN_NAME.search(name)
    return bool(named) or is_admin_path(path)


@lru_cache(maxsize=500)
def packages_in(text: str) -> frozenset[str]:
    """The names of the packages that a package.json asks for."""
    try:
        data = json.loads(text)
        lists = [data.get(key) for key in ("dependencies", "devDependencies")]
    except (ValueError, RecursionError, AttributeError):
        return frozenset()
    return frozenset(name for found in lists if isinstance(found, dict) for name in found)


@once_per_repo
def app_of(repo: Repo, path: str) -> tuple[str, Kind]:
    """(the app's folder, its kind), judged by the nearest package.json."""
    for parent in list(PurePosixPath(path).parents)[:30]:
        folder = "" if parent == PurePosixPath(".") else f"{parent}/"
        if f"{folder}package.json" not in repo.files:
            continue
        packages = packages_in(repo.files[f"{folder}package.json"])
        folders = path[len(folder) :].split("/")[:-1]
        if packages & {"@tanstack/react-start", "@tanstack/start"}:
            return folder, Kind.START
        if any(
            n == f or (f[-1] == "/" and n.startswith(f))
            for n in packages
            for f in _SERVER_FRAMEWORKS
        ):
            return folder, Kind.OTHER
        if folders[:1] and folders[0] in _SERVER_FOLDERS or "server" in folders:
            return folder, Kind.OTHER  # for example an edge function next to a Vite app
        configs = (f"{folder}vite.config.{ending}" for ending in ("ts", "js", "mts", "mjs"))
        if packages & {"vite", "react-scripts"} or any(c in repo.files for c in configs):
            return folder, Kind.BROWSER
        return folder, Kind.OTHER
    return "", Kind.OTHER


def runs_in_browser(kind: Kind, path: str, code: str) -> bool:
    """Does this piece of code run where the visitor can change it?"""
    if kind is Kind.START:
        on_server = "/server/" in path or ".server." in path or SERVER_CODE.search(code)
        return not on_server
    return kind is Kind.BROWSER
