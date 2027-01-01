"""How a check tells that a Semgrep rule is wrong about one value.

Semgrep's rules look at one file and know a cleaning function only by its name. Some checks look
closer: they read the function itself, or follow a list through a loop. If such a check can prove
that a value does no harm, it hands over a mark for exactly that piece of code, next to its normal
findings. The engine then drops the finding about the same piece of code, and the marks.

A mark needs a proof. If a check is not sure, doesn't finish or crashes, there is no mark and the
finding stays. So this can only ever remove an alarm, for a reason that is in the code itself:
never because of a name or a comment alone.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping

from breaksec.models import Finding, Label

_MARK = "breaksec.harmless."
_DOOR = _MARK + "door"
# What a door for certain people only answers: whose object is this, and who may open this page?
# The rule of threat 1 for JavaScript follows the checks itself.
_ANSWERED = {
    "breaksec.t01.python-unprotected-admin",
    "breaksec.t02.object-by-request-id",
    "breaksec.t02.python-object-owner",
}


def harmless(rules: str, path: str, start: int, end: int) -> Finding:
    """A mark: the rules "t11" (or one rule, "t05.unchecked-quantity") are wrong about this code.

    Code that starts with "." also stands for the object in front of it: `.innerHTML = name`.
    """
    return Finding(_MARK + rules, path, 0, "", "", Label.MANUAL_CHECK, "", "", start, end)


def harmless_door(path: str, start: int, end: int) -> Finding:
    """A mark: only certain people can come to this code, see closed_doors.py."""
    return Finding(_DOOR, path, 0, "", "", Label.MANUAL_CHECK, "", "", start, end)


def without_harmless(findings: list[Finding], files: Mapping[str, str]) -> list[Finding]:
    """Drop the marks, and every finding about the code that a mark is about."""
    marks: defaultdict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        if f.rule_id.startswith(_MARK):
            marks[f.path, f.rule_id.removeprefix(_MARK)].append(f)
    if not marks:
        return findings
    kept = []
    for f in findings:
        rule = f.rule_id.removeprefix("breaksec.")
        about = [*marks.get((f.path, rule), ()), *marks.get((f.path, rule.partition(".")[0]), ())]
        text = files.get(f.path, "")
        closed = marks.get((f.path, "door"), ()) if f.rule_id in _ANSWERED else ()
        if (
            not f.rule_id.startswith(_MARK)
            and not any(_same_code(f, mark, text) for mark in about)
            and not any(_has_line(mark, f.line, text) for mark in closed)
        ):
            kept.append(f)
    return kept


def _has_line(door: Finding, line: int, text: str) -> bool:
    """Is this line in the code of the door? A line that it shares with other code is not."""
    first = text.count("\n", 0, door.start) + 1
    whole_lines = text.count("\n", door.start, door.end) + (text[door.end : door.end + 1] in "\r\n")
    return first <= line < first + whole_lines


def _same_code(finding: Finding, mark: Finding, text: str) -> bool:
    """Is the finding about the marked code? It may have brackets around it."""
    if not finding.start <= mark.start < mark.end <= finding.end:
        return False
    before, after = text[finding.start : mark.start], text[mark.end : finding.end]
    called_on = text.startswith((".", "?."), mark.start)
    return not after.strip(" \r\n);") and (called_on or not before.strip(" \r\n("))
