"""What `doors` knows about a door, as one more sentence for the findings about its code.

Threat 2 reports code that picks an object by an id from the request and never asks whose it is, and
threat 1 a Python admin route without a check. Both read mostly that code alone. `doors` also reads
what runs before it, such as `if x_key != JOB_KEY: raise ...` or `crewRole("lead")`.

That is no proof that the finding is wrong: the key can be missing in the settings, and a role can
belong to many people who may not touch each other's things. So a finding never disappears here. If
`doors` says that only certain people can open the door, the finding becomes "please check", and
says what BREAK saw.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace
from functools import lru_cache

from breaksec.checks.open_doors import _Door, _doors_of
from breaksec.doors import Opens
from breaksec.models import Finding, Label, Repo

_MARK = "breaksec.closed-door"  # no finding, only a message to the engine
_RULES = {
    "breaksec.t01.python-unprotected-admin",
    "breaksec.t02.object-by-request-id",
    "breaksec.t02.python-object-owner",
}
_SEEN = (
    " BREAK also saw a check that seems to let only certain people or your own server in. This is "
    "fine if all of them may do this with everybody's things, and if the check also refuses when "
    "a key or setting is missing."
)


def check(repo: Repo) -> list[Finding]:
    """A mark for the code of each door that only certain people can open."""
    places: dict[tuple[str, int], list[_Door]] = defaultdict(list)
    for one in _doors_of(repo):  # GET and PATCH can be on one line, with one guard each
        places[one.door.path, one.door.line].append(one)
    return [
        Finding(_MARK, path, 0, "", "", Label.MANUAL_CHECK, "", "", doors[0].start, doors[0].end)
        for (path, _), doors in places.items()
        if all(one.door.opens is Opens.CERTAIN for one in doors)
    ]


def with_closed_doors(findings: list[Finding], files: Mapping[str, str]) -> list[Finding]:
    """Without the marks, and with the sentence at each finding in the code of a marked door."""
    closed: dict[str, set[int]] = defaultdict(set)
    for mark in findings:
        if mark.rule_id == _MARK:
            closed[mark.path].update(lines_of(mark, files))
    return [
        replace(f, label=Label.MANUAL_CHECK, message=f.message + _SEEN)
        if f.rule_id in _RULES and f.line in closed[f.path]
        else f
        for f in findings
        if f.rule_id != _MARK
    ]


def lines_of(door: Finding, files: Mapping[str, str]) -> range:
    """The numbers of the lines with the code of this door"""
    ends = _line_ends(files.get(door.path, ""))
    return range(bisect_left(ends, door.start) + 1, bisect_left(ends, door.end) + 2)


@lru_cache(maxsize=10)
def _line_ends(text: str) -> list[int]:
    return [match.start() for match in re.finditer("\n", text)]
