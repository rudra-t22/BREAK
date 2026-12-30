"""Who gets through a database rule, and how such answers become doors."""

from __future__ import annotations

from enum import IntEnum
from typing import NamedTuple

from breaksec.doors._door import Does, Door, Opens


class Answer(IntEnum):
    """From closed to open. So max() is the answer for `a or b`, and min() that for `a and b`."""

    CERTAIN = 0  # a role, one fixed person, or nobody except the app's own server
    OWN = 1  # everyone who has an account, but it depends on who they are
    UNSURE = 2
    ACCOUNT = 3  # everyone who has an account, for all rows
    EVERYONE = 4


_OPENS = {
    Answer.CERTAIN: Opens.CERTAIN,
    Answer.OWN: Opens.ACCOUNT,
    Answer.UNSURE: Opens.UNSURE,
    Answer.ACCOUNT: Opens.ACCOUNT,
    Answer.EVERYONE: Opens.EVERYONE,
}

# What a browser can do with a table, and the words for it. The worst comes last.
USES = {
    "select": ("read", Does.READS),
    "insert": ("add to", Does.CHANGES),
    "update": ("change", Does.CHANGES),
    "delete": ("delete from", Does.DELETES),
}


class Use(NamedTuple):
    """The answer for one kind of use, and the rule that gives it."""

    answer: Answer
    path: str
    line: int


def make_door(name: str, kind: str, does: Does, use: Use) -> Door:
    personal = use.answer is Answer.OWN
    return Door(name, kind, _OPENS[use.answer], does, use.path, use.line, personal)


def table_doors(thing: str, uses: dict[str, Use]) -> list[Door]:
    """One door for all uses with the same answer: "read and add to table boats"."""
    doors = []
    for answer in sorted({use.answer for use in uses.values()}):
        same = [command for command in USES if command in uses and uses[command].answer is answer]
        words = [USES[command][0] for command in same]
        if "insert" in same and "update" in same:
            words.remove("add to")  # "change" says enough
        text = " and ".join([", ".join(words[:-1]), words[-1]] if words[1:] else words)
        worst = same[-1]
        doors.append(make_door(f"{text} {thing}", "table", USES[worst][1], uses[worst]))
    return doors
