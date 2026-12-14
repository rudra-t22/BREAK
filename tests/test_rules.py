"""Tests for the Semgrep rule itself, plus rule + fixer together.

Fixture files carry their own expectations as comments, a convention borrowed
from Semgrep:  `# ruleid: <id>` means "the next line MUST be flagged",
`# ok: <id>` means "the next line must NOT be flagged".
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES, requires_semgrep

from guard.detect.semgrep import SemgrepDetector
from guard.engine import Status, fix_repo

RULE = "python.unsafe-yaml-load"
DIR = FIXTURES / "unsafe_yaml_load"
pytestmark = [requires_semgrep, pytest.mark.semgrep]


def expected_lines(path: Path, kind: str) -> set[int]:
    lines = path.read_text(encoding="utf-8").splitlines()
    pat = re.compile(rf"#\s*{kind}:\s*{re.escape(RULE)}\b")
    return {i + 2 for i, line in enumerate(lines) if pat.search(line)}  # annotation is 1 line above


@pytest.fixture(scope="module")
def detector() -> SemgrepDetector:
    return SemgrepDetector()


def flagged_lines(detector: SemgrepDetector, path: Path) -> set[int]:
    return {f.start_line for f in detector.scan([path]).findings if f.rule_id == RULE}


def test_flags_every_bad_sample(detector: SemgrepDetector) -> None:
    bad = DIR / "bad.py"
    assert flagged_lines(detector, bad) == expected_lines(bad, "ruleid")


def test_no_false_positives_on_good_samples(detector: SemgrepDetector) -> None:
    good = DIR / "good.py"
    assert expected_lines(good, "ok")  # sanity: the fixture has annotations
    assert flagged_lines(detector, good) == set()


def test_fix_matches_golden_file(detector: SemgrepDetector, tmp_path: Path) -> None:
    """Before/after: fixing bad.py must produce exactly bad_fixed.py."""
    target = tmp_path / "bad.py"
    shutil.copy(DIR / "bad.py", target)
    outcomes, _ = fix_repo(tmp_path, detector, test_cmd=None)

    statuses = [o.status for o in outcomes]
    assert statuses.count(Status.FIXED) == 5
    assert statuses.count(Status.SKIPPED) == 1  # the bare `load(...)` call
    expected = (DIR / "bad_fixed.py").read_text(encoding="utf-8")
    assert target.read_text(encoding="utf-8") == expected
