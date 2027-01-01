"""How a check adds what it has seen to a finding of a Semgrep rule.

Semgrep's rules look at one file and know a cleaning function only by its name. Some checks look
closer, for example into the function itself. They can't be certain that the code is fine: that
depends on many small things. So what they saw never hides a finding. It only turns "this is a
mistake" into "please check", and adds a sentence that says what to look at.

A check can't change the finding of another one. It hands over a mark next to its normal findings,
and the engine calls without_harmless() to use the marks and remove them.

The one mark that does remove findings is the one for a door, see closed_doors.py.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace

from breaksec.models import Finding, Label

_MARK = "breaksec.seen."
_DOOR = _MARK + "door"
# What a door for certain people only answers: whose object is this, and who may open this page?
# The rule of threat 1 for JavaScript follows the checks itself.
_ANSWERED = {
    "breaksec.t01.python-unprotected-admin",
    "breaksec.t02.object-by-request-id",
    "breaksec.t02.python-object-owner",
}


def seen(rules: str, path: str, start: int, end: int, sentence: str) -> Finding:
    """A mark: what the rules "t11" (or one rule, "t05.unchecked-quantity") report here is only a
    question. "Here": their code ends between `start` and `end`. The sentence says why."""
    return Finding(_MARK + rules, path, 0, sentence, "", Label.MANUAL_CHECK, "", "", start, end)


def harmless_door(path: str, start: int, end: int) -> Finding:
    """A mark: only certain people can come to this code, see closed_doors.py."""
    return Finding(_DOOR, path, 0, "", "", Label.MANUAL_CHECK, "", "", start, end)


def without_harmless(findings: list[Finding], files: Mapping[str, str]) -> list[Finding]:
    """The findings without the marks, and with what the marks say about them."""
    marks: defaultdict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        if f.rule_id.startswith(_MARK):
            marks[f.path, f.rule_id.removeprefix(_MARK)].append(f)
    if not marks:
        return findings
    kept = []
    for f in findings:
        if f.rule_id.startswith(_MARK):
            continue
        closed = marks.get((f.path, "door"), ()) if f.rule_id in _ANSWERED else ()
        if any(_has_line(mark, f.line, files.get(f.path, "")) for mark in closed):
            continue
        kept.append(_with_what_was_seen(f, marks))
    return kept


def _with_what_was_seen(f: Finding, marks: Mapping[tuple[str, str], list[Finding]]) -> Finding:
    """Turn a finding that says "this is wrong" into a question, if there is a mark for it."""
    rule = f.rule_id.removeprefix("breaksec.")
    about = [*marks.get((f.path, rule), ()), *marks.get((f.path, rule.partition(".")[0]), ())]
    mark = next((mark for mark in about if mark.start < f.end <= mark.end), None)
    return as_question(f, mark.message) if mark else f


def as_question(f: Finding, sentence: str) -> Finding:
    """The same finding as "please check", with one more sentence. A question stays as it is."""
    if f.label is Label.MANUAL_CHECK:
        return f
    return replace(f, label=Label.MANUAL_CHECK, message=f"{f.message} {sentence}")


def _has_line(door: Finding, line: int, text: str) -> bool:
    """Is this line in the code of the door? A line that it shares with other code is not."""
    first = text.count("\n", 0, door.start) + 1
    whole_lines = text.count("\n", door.start, door.end) + (text[door.end : door.end + 1] in "\r\n")
    return first <= line < first + whole_lines
