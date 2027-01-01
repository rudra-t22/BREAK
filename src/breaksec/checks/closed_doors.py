"""Nobody who may not be there can open this door, so "whose object is it?" is already answered.

Threat 2 reports code that picks an object by an id from the request and never asks whose it is.
It reads that code alone. `doors` also reads what runs before it:

    crews.get("/:crewId", crewRole("lead"), ...)   the guard looks the visitor up in this crew
    @roles_accepted("admin", "agent")              only for staff
    if x_key != settings.job_key: raise ...        only for the app's own server (threat 1 too)

If such a door is surely only for certain people, its code gets a mark (see _harmless.py). The
engine then drops what threat 2 said about it, and for Python what threat 1 said. A door with an
open question gets none. Nor does one for a role that many people have, such as sellers: each of
them has things of their own.
"""

from __future__ import annotations

import re
from collections import defaultdict

from breaksec.checks._harmless import harmless_door
from breaksec.checks.open_doors import _Door, _doors_of
from breaksec.doors import Opens
from breaksec.models import Finding, Repo

# role("seller"), @role_required("teacher"): people who may not touch each other's things
_MANY_HAVE_IT = re.compile(
    r"(?i)(?<![a-z])(?:user|customer|client|buyer|seller|vendor|merchant|host|landlord|tenant"
    r"|student|teacher|instructor|tutor|coach|trainer|author|creator|driver|courier|patient"
    r"|doctor|freelancer|employer|owner|member)s?(?![a-z])"
)
_ROLE_ASKED = re.compile(r"(?i)\b\w*role\w*[\"'\])?]{0,3}\s?(?:\(|[!=]==?|\bin\b)[^\n]{0,200}")


def _code_end(text: str, start: int, end: int) -> int:
    """Where the code of a door really ends: before the next line that isn't further to the right.

    What follows can be a function that other doors use too.
    """
    lines = text[start:end].splitlines(keepends=True)
    left = len(lines[0]) - len(lines[0].lstrip())
    at, in_head = start, True
    for line in lines:
        word = line.strip()
        if word and len(line) - len(line.lstrip()) <= left and not word.startswith((")", "}", "]")):
            # The decorators of Python, and the `def` below them
            if not in_head:
                break
            in_head = word.startswith("@")
        at += len(line)
    return at


def _is_closed(one: _Door) -> bool:
    asked = " ".join(match[0] for match in _ROLE_ASKED.finditer(one.code))
    return one.door.opens is Opens.CERTAIN and not _MANY_HAVE_IT.search(asked)


def check(repo: Repo) -> list[Finding]:
    places = defaultdict(list)
    for one in _doors_of(repo):  # GET and PATCH can be on one line, with one guard each
        places[one.door.path, one.door.line].append(one)
    marks = []
    for (path, _), doors in places.items():
        if all(map(_is_closed, doors)):
            start, end = min(one.start for one in doors), min(one.end for one in doors)
            marks.append(harmless_door(path, start, _code_end(repo.files[path], start, end)))
    return marks
