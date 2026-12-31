"""Compare `breaksec doors` with the right answers.

    python tests/core/score_doors.py tests/breaker/doors2

Each app has its code in app/ and its answers in truth.txt, one line for each route:
METHOD /path | app/file:line | everyone, account or certain | why

"Too safe" is the dangerous mistake: BREAK says that fewer people can open the route than is true.
A door with a second way in counts by its answer for everybody else, with "+ warning".
Add --detail to see each route whose answer is not right.
"""

import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "src"))

from breaksec.doors import Opens, javascript, python  # noqa: E402
from breaksec.safety import load_repo  # noqa: E402

ORDER = [Opens.EVERYONE, Opens.UNSURE, Opens.ACCOUNT, Opens.CERTAIN]
PLACEHOLDER = re.compile(r"<[^>]*>|\{[^}]*\}|\[[^\]]*\]|:\w+")  # the id in /boats/{id}
NEAR = 3  # lines


def address(path: str) -> str:
    return PLACEHOLDER.sub("*", path).rstrip("/") or "/"


def find(doors: list, method: str, path: str, place: str) -> list:
    """The doors for this route: with the same address, or else at the same place in the code."""
    doors = [d for d in doors if d.name.split(" ")[0] in (method, "ANY", "ALL")]
    same = [d for d in doors if address(d.name.split(" ", 1)[-1]) == address(path)]
    file, _, line = place.removeprefix("app/").rpartition(":")
    return same or [d for d in doors if d.path == file and abs(d.line - int(line)) <= NEAR]


def verdict(found: list, truth: Opens) -> str:
    if not found:
        return "missing"
    door = min(found, key=lambda d: ORDER.index(d.opens))
    says, warned = door.opens, ""
    if door.otherwise and door.otherwise is not Opens.UNSURE:
        says, warned = door.otherwise, " + warning"
    if says is Opens.UNSURE:
        return "not sure"
    if says is truth:
        return "right" + warned
    return ("TOO SAFE" if ORDER.index(says) > ORDER.index(truth) else "too open") + warned


def main() -> None:
    total = Counter()
    for truth in sorted(Path(sys.argv[1]).glob("*/truth.txt")):
        repo = load_repo(truth.parent / "app")
        doors = [*python.check(repo), *javascript.check(repo)]
        counts = Counter()
        for line in filter(str.strip, truth.read_text("utf-8").splitlines()):
            route, place, answer = [part.strip() for part in line.split("|")][:3]
            method, path = route.split(None, 1)
            result = verdict(find(doors, method, path, place), Opens(answer.lower()))
            counts[result] += 1
            if "--detail" in sys.argv and not result.startswith("right"):
                print(f"  {result}: {truth.parent.name} {line[:120]}")
        print(f"{truth.parent.name}: {dict(counts)}")
        total += counts
    print(f"all {sum(total.values())} routes: {dict(total)}")


if __name__ == "__main__":
    main()
