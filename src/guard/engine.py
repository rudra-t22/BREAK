"""The fix loop: for each finding, patch -> re-scan -> test -> keep or roll back.

This is the part that makes guard more than a linter. Nothing is kept unless
it has been verified, and nothing is ever committed or merged: the output is a
changed working tree for a human to review (`git diff`) or a PR.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path

from guard.detect import Detector
from guard.fix import Patch, get_fixer
from guard.models import Finding, ScanResult
from guard.verify import TestRun, check_rescan, run_tests


class Status(StrEnum):
    FIXED = "fixed"  # patched and verified
    PROPOSED = "proposed"  # dry run: patch computed, not applied or verified
    REJECTED = "rejected"  # patched, failed verification, rolled back
    SKIPPED = "skipped"  # no fixer, or fixer declined


@dataclass(frozen=True)
class Outcome:
    finding: Finding
    status: Status
    reason: str = ""
    diff: str = ""


class BaselineTestsFailing(RuntimeError):
    """Tests fail before we change anything, so they can't tell us if a fix broke something."""


def _read(path: Path) -> str:
    # newline="" keeps \r\n vs \n exactly as-is, so we don't rewrite every line on Windows
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


def _write(path: Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def fix_repo(
    repo: Path,
    detector: Detector,
    test_cmd: list[str] | None,
    dry_run: bool = False,
) -> tuple[list[Outcome], TestRun | None]:
    repo = repo.resolve()
    root = repo if repo.is_dir() else repo.parent  # where tests run; diffs are relative to it
    scan = detector.scan([repo])

    baseline = None
    if test_cmd and not dry_run and any(get_fixer(f.fixer) for f in scan.findings):
        baseline = run_tests(root, test_cmd)
        if not baseline.passed:
            raise BaselineTestsFailing(baseline.output)

    by_file: dict[Path, list[Finding]] = defaultdict(list)
    for f in scan.findings:
        by_file[f.path.resolve()].append(f)

    outcomes: list[Outcome] = []
    for path, findings in by_file.items():
        current = scan.for_file(path)
        # Bottom-to-top: an edit only moves text AFTER it, so positions of the
        # findings we haven't handled yet (which are above) stay correct.
        for finding in sorted(findings, key=lambda f: (f.start_line, f.start_col), reverse=True):
            outcome, current = _fix_one(root, path, finding, current, detector, test_cmd, dry_run)
            outcomes.append(outcome)

    outcomes.sort(key=lambda o: (str(o.finding.path), o.finding.start_line))
    return outcomes, baseline


def _fix_one(
    root: Path,
    path: Path,
    finding: Finding,
    before: ScanResult,
    detector: Detector,
    test_cmd: list[str] | None,
    dry_run: bool,
) -> tuple[Outcome, ScanResult]:
    # Report paths relative to the repo, like git does, so a diff can be applied
    # with `git apply` and reads the same on every machine.
    shown = replace(finding, path=path.relative_to(root))
    fixer = get_fixer(finding.fixer)
    if fixer is None:
        return Outcome(shown, Status.SKIPPED, "no automatic fix for this rule yet"), before

    original = _read(path)
    fixed = fixer.apply(original, finding)
    if fixed is None or fixed == original:
        return Outcome(shown, Status.SKIPPED, "fixer declined: not provably safe"), before
    diff = Patch(shown, original, fixed).diff()
    if dry_run:
        return Outcome(shown, Status.PROPOSED, "dry run, not verified", diff), before

    _write(path, fixed)
    keep = False
    try:
        after = detector.scan([path]).for_file(path)
        problem = check_rescan(before, after, finding)
        if problem is None and test_cmd:
            tests = run_tests(root, test_cmd)
            if not tests.passed:
                problem = "tests failed after fix:\n" + tests.output
        if problem:
            return Outcome(shown, Status.REJECTED, problem, diff), before
        keep = True
        evidence = "re-scan clean, tests pass" if test_cmd else "re-scan clean (tests not run)"
        return Outcome(shown, Status.FIXED, evidence, diff), after
    finally:
        if not keep:
            _write(path, original)  # roll back, even if something above crashed
