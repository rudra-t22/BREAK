"""Verification: decide whether a fix may be kept.

A fix is accepted only if BOTH checks pass:
  1. Re-scan: the finding is gone, and nothing new appeared in that file.
  2. Tests:   the repo's own test suite still passes.
Check 1 proves the fix did what it claimed. Check 2 is our best available
evidence that it didn't break anything else.
"""

from __future__ import annotations

import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from guard.models import Finding, ScanResult

# pytest's exit code when it found no tests at all (not a failure, but not proof either)
PYTEST_NO_TESTS = 5


@dataclass(frozen=True)
class TestRun:
    __test__ = False  # stop pytest from trying to collect this class as a test

    ran: bool  # False if the suite had no tests
    passed: bool
    returncode: int
    output: str


def run_tests(repo: Path, cmd: list[str], timeout: int = 900) -> TestRun:
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return TestRun(ran=True, passed=False, returncode=-1, output="test run timed out")
    tail = "\n".join((proc.stdout + proc.stderr).strip().splitlines()[-20:])
    if proc.returncode == PYTEST_NO_TESTS:
        return TestRun(ran=False, passed=True, returncode=proc.returncode, output=tail)
    return TestRun(ran=True, passed=proc.returncode == 0, returncode=proc.returncode, output=tail)


def check_rescan(before: ScanResult, after: ScanResult, finding: Finding) -> str | None:
    """Compare scans of ONE file before and after a fix. None means OK, else why not.

    We compare counts per rule, not exact positions, because a fix can shift
    the columns of everything after it on the same line.
    """
    b = Counter(f.rule_id for f in before.findings)
    a = Counter(f.rule_id for f in after.findings)
    if a[finding.rule_id] != b[finding.rule_id] - 1:
        return f"finding not resolved ({b[finding.rule_id]} -> {a[finding.rule_id]} matches)"
    new = [rule for rule in a if a[rule] > b[rule]]
    if new:
        return f"fix introduced new findings: {', '.join(sorted(new))}"
    if len(after.errors) > len(before.errors):
        return "file no longer scans cleanly (possible syntax error)"
    return None
