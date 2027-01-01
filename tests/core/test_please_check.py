"""Code that is probably fine, but only probably: BREAK asks, and says what it has seen.

Each example app in please_check/ has a twin with the mistake, which has to be reported too.
"""

from pathlib import Path

import pytest
from cases import describe, load_cases, scan_cases, threats_of

from breaksec.models import Label

CASES = load_cases(Path(__file__).parent / "please_check")
IDS = [case.folder.name for case in CASES]


@pytest.fixture(scope="module")
def found():
    return scan_cases(CASES)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_mistakes_are_reported(case, found):
    lines = map(describe, found[case.folder, "vulnerable"])
    ours = [line for line in lines if line.split()[1] in threats_of(case)]
    assert sorted(ours) == sorted(case.expected.elements())


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_good_twin_is_only_a_question(case, found):
    ours = [f for f in found[case.folder, "safe"] if f.rule_id.split(".")[1] in threats_of(case)]
    assert ours
    for f in ours:
        assert f.label is Label.MANUAL_CHECK
        assert "BREAK saw" in f.message and "Check that" in f.message
