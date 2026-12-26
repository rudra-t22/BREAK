"""Measure the rules on the Breaker's cases: python tests/core/score.py tests/breaker/blind

Precision: of the lines BREAK reported, how many were really vulnerable?
Recall: of the lines that are really vulnerable, how many did BREAK report?
"""

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "src"))

from cases import describe, load_cases, scan_cases  # noqa: E402

base = Path(sys.argv[1])
cases = load_cases(base)
found = scan_cases(cases)
hits, false_alarms, missed = Counter(), Counter(), Counter()
for case in cases:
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
