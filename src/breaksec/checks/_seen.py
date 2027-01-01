"""How a check adds what it has seen to a finding of a Semgrep rule.

Semgrep's rules look at one file and know a cleaning function only by its name. Some checks look
closer, for example into the function itself. They can't be certain that the code is fine: that
depends on many small things. So what they saw never hides a finding. It only turns "this is a
mistake" into "please check", and adds a sentence that says what to look at.

A check can't change the finding of another one. It hands over a mark next to its normal findings,
and the engine calls with_what_was_seen() to use the marks and remove them.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace

from breaksec.models import Finding, Label

_MARK = "breaksec.seen."


def seen(rules: str, path: str, start: int, end: int, sentence: str) -> Finding:
    """A mark: what the rules "t11" (or one rule, "t05.unchecked-quantity") report here is only a
    question. "Here": their code ends between `start` and `end`. The sentence says why."""
    return Finding(_MARK + rules, path, 0, sentence, "", Label.MANUAL_CHECK, "", "", start, end)


def with_what_was_seen(findings: list[Finding]) -> list[Finding]:
    """The findings without the marks, and with what the marks say about them."""
    marks: defaultdict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        if f.rule_id.startswith(_MARK):
            marks[f.path, f.rule_id.removeprefix(_MARK)].append(f)
    return [_add_marks(f, marks) for f in findings if not f.rule_id.startswith(_MARK)]


def _add_marks(f: Finding, marks: Mapping[tuple[str, str], list[Finding]]) -> Finding:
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
