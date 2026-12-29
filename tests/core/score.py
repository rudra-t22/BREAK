"""Measure the rules on the Breaker's cases: python tests/core/score.py tests/breaker/blind

Precision: of the lines BREAK reported, how many were really vulnerable?
Recall: of the lines that are really vulnerable, how many did BREAK report?

The last lines count mistakes instead of lines: a report of the same threat in the same file, at
most NEAR lines away, is the same mistake. They also show how often BREAK is right when it says that
it is sure, and when it only asks to check.
"""

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "src"))

from cases import describe, load_cases, scan_cases  # noqa: E402

from breaksec.models import Label  # noqa: E402

NEAR = 10

base = Path(sys.argv[1])
cases = load_cases(base)
found = scan_cases(cases)
hits, false_alarms, missed = Counter(), Counter(), Counter()
mistakes = Counter()  # found, missed, and right and wrong reports per kind of label


def place(line: str) -> tuple[str, int, str]:
    where, threat = line.rsplit(" ", 1)
    path, number = where.rsplit(":", 1)
    return path, int(number), threat


def count_mistakes(case) -> None:
    left = set(map(place, case.expected))
    reports = {}  # one line can have two reports: then the certain one counts
    for f in found[case.folder, "vulnerable"]:
        key = place(describe(f))
        reports[key] = "sure" if reports.get(key) == "sure" else KIND.get(f.label, "sure")
    # Exact matches first, so that a report nearby can't take the place of the right one.
    for reach in (0, NEAR):
        for path, number, threat in sorted(reports):
            near = [x for x in left if x[0] == path and x[2] == threat]
            near = [x for x in near if abs(x[1] - number) <= reach]
            if near:
                left.remove(min(near, key=lambda x: abs(x[1] - number)))
                mistakes["found"] += 1
                mistakes[threat, "found"] += 1
                mistakes[reports.pop((path, number, threat)), "right"] += 1
    mistakes["missed"] += len(left)
    mistakes.update((threat, "missed") for _, _, threat in left)
    for kind in reports.values():
        mistakes[kind, "wrong"] += 1
    for key in {(describe(f), KIND.get(f.label, "sure")) for f in found[case.folder, "safe"]}:
        mistakes[key[1], "wrong"] += 1


KIND = {Label.MANUAL_CHECK: "check"}
for case in cases:
    count_mistakes(case)
    name = case.folder.relative_to(base).as_posix()
    # A line counts once, even if two rules for the same threat report it.
    wanted = set(case.expected)
    reported = set(map(describe, found[case.folder, "vulnerable"]))
    noise = {"safe/" + describe(f) for f in found[case.folder, "safe"]}
    for line in wanted & reported:
        hits[line.split()[-1]] += 1
    for line in (reported - wanted) | noise:
        false_alarms[line.split()[-1]] += 1
        print(f"FALSE ALARM {name}: {line}")
    for line in wanted - reported:
        missed[line.split()[-1]] += 1
        print(f"MISSED      {name}: {line}")
for t in sorted(hits | false_alarms | missed):
    h, a, m = hits[t], false_alarms[t], missed[t]
    precision = f"{h / (h + a):.0%}" if h + a else "n/a"
    recall = f"{h / (h + m):.0%}" if h + m else "n/a"
    print(f"{t}: precision {precision} ({h}/{h + a}), recall {recall} ({h}/{h + m})")
for t in sorted(hits | missed):
    print(
        f"{t}: {mistakes[t, 'found']}/{mistakes[t, 'found'] + mistakes[t, 'missed']} mistakes found"
    )
total = mistakes["found"] + mistakes["missed"]
print(f"mistakes found: {mistakes['found']}/{total}")
for kind in ("sure", "check"):
    right, wrong = mistakes[kind, "right"], mistakes[kind, "wrong"]
    print(f"reports that say '{kind}': {right}/{right + wrong} right")
