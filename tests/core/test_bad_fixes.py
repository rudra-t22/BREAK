"""No fix may be offered where the Breaker showed that it would break the app.

Each folder's note.md explains what went wrong. Reporting the problem is fine there;
changing the code is not.
"""

from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest
from cases import Case, scan_cases

from breaksec.engine import propose
from breaksec.safety import load_repo

BASE = Path(__file__).parents[1] / "breaker" / "adversarial" / "bad-fixes"


def load(folder: Path) -> Case:
    repo = load_repo(folder)
    return Case(folder, {"input": replace(repo, tracked=frozenset(repo.files))}, Counter())


CASES = [load(note.parent) for note in sorted(BASE.glob("*/note.md"))]


@pytest.fixture(scope="module")
def found():
    return scan_cases(CASES)


@pytest.mark.parametrize("case", CASES, ids=[c.folder.name for c in CASES])
def test_no_fix_is_offered(case, found):
    fixes = [propose(case.repos["input"], f) for f in found[case.folder, "input"]]
    assert [f.path for f in fixes if f] == []
