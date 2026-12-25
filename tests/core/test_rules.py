"""Check every Builder's rule against its own cases in tests/rules/."""

import re
from pathlib import Path

import pytest
from cases import describe, load_cases, scan_cases

from breaksec.cli import fix_repo
from breaksec.safety import load_repo

BASE = Path(__file__).parents[1] / "rules"
CASES = load_cases(BASE)
IDS = [c.folder.relative_to(BASE).as_posix() for c in CASES]


@pytest.fixture(scope="module")
def found():
    return scan_cases(CASES)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_finds_exactly_the_expected_lines(case, found):
    assert sorted(map(describe, found[case.folder, "vulnerable"])) == sorted(
        case.expected.elements()
    )


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_quiet_on_safe_code(case, found):
    assert [describe(f) for f in found[case.folder, "safe"]] == []


def test_every_finding_is_complete(found):
    for f in (f for findings in found.values() for f in findings):
        assert re.fullmatch(r"breaksec\.t\d\d\.[a-z0-9-]+", f.rule_id)
        assert f.message and f.guidance and f.cwe.startswith("CWE-") and f.owasp


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_fixes_give_the_expected_files(case):
    if not (case.folder / "fixed").is_dir():
        pytest.skip("this case has no fix")
    fixed, _ = fix_repo(case.repos["vulnerable"], approve=lambda _: True, write=False)
    changed = {p: t for p, t in fixed.files.items() if case.repos["vulnerable"].files.get(p) != t}
    assert changed == load_repo(case.folder / "fixed").files
