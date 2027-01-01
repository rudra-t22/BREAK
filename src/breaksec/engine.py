"""Detect findings, propose fixes, and verify each fix before a person sees it."""

from __future__ import annotations

import pkgutil
import threading
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping
from dataclasses import replace
from importlib import import_module
from types import ModuleType

from breaksec import checks, fixers
from breaksec.app_code import test_files
from breaksec.check_runner import run_checks
from breaksec.checks import closed_doors, open_doors
from breaksec.checks._harmless import without_harmless
from breaksec.coverage import not_covered
from breaksec.models import Finding, Fix, Label, Repo, ScanResult
from breaksec.semgrep_runner import SemgrepError, parse_warnings, run_semgrep

PAID = "breaksec.t06.paid-without-proof"
OWNER = "breaksec.t02.object-by-request-id"
KEY_IN_CODE = "breaksec.t03.secret-key-in-code"
KEYS = {KEY_IN_CODE, "breaksec.t03.python-secret-key-in-code", "breaksec.t13.env-file-tracked"}
# These run after the others, in this order, so that they can't take the time that the others need.
# The first ones only say that a finding may be wrong, and the doors read the most code.
LAST = ["t05_checked_lists", "t11_escaped", "closed_doors", "open_doors"]
MAX_FINDINGS = 1_000  # more than anyone reads; a hostile file can hold many thousands


def _modules(package: ModuleType) -> Iterator[ModuleType]:
    """Import every module below a package, so adding a file is enough to register it.

    A file name that starts with "_" is a helper, not a check or fixer.
    """
    for info in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        if not info.ispkg and "._" not in info.name:
            yield import_module(info.name)


def _file_name(module: str) -> str:
    return module.rpartition(".")[2]


def scan(repo: Repo, tell: Callable[[str], None] = lambda text: None) -> ScanResult:
    """Run the Semgrep rules and the repo checks at the same time."""
    checked = _start_checks(repo)
    try:
        code = run_semgrep(repo, tell)
    except SemgrepError as error:  # the checks don't need Semgrep, so they still count
        code = ScanResult([], [f"NOT CHECKED: the code rules did not finish: {error}"])
    tell("Looking at how the files work together...")
    return _add_checks(repo, code, checked())


Checked = tuple[list[Finding], list[str]]


def _start_checks(repo: Repo) -> Callable[[], Checked]:
    """Start the repo checks. Gives a function that waits for them and returns their results."""
    names = [module.__name__ for module in _modules(checks)]
    names.sort(key=lambda name: LAST.index(_file_name(name)) if _file_name(name) in LAST else -1)
    answers: list[Checked | Exception] = []

    def work() -> None:
        try:
            answers.append(run_checks(repo, names))
        except Exception as error:  # noqa: BLE001 - raised below, where the user can see it
            answers.append(error)

    # "daemon": after Ctrl+C, BREAK ends without waiting for it.
    thread = threading.Thread(target=work, daemon=True)
    thread.start()

    def results() -> Checked:
        while thread.is_alive():
            thread.join(0.2)  # without a limit, Ctrl+C has to wait
        if isinstance(answers[0], Exception):
            raise answers[0]
        return answers[0]

    return results


def _add_checks(repo: Repo, code: ScanResult, checked: Checked) -> ScanResult:
    found, problems = checked
    warnings = [*not_covered(repo), *repo.warnings, *code.warnings, *problems]
    findings = _one_per_mistake([*code.code_findings, *found], repo.files)
    tests = test_files(repo)
    findings = _without_tests(findings, tests)
    findings.sort(key=lambda f: (f.path, f.line, f.rule_id, f.start))
    if len(findings) > MAX_FINDINGS:
        warnings.append(f"showing the first {MAX_FINDINGS} of {len(findings)} findings")
        findings = findings[:MAX_FINDINGS]
    return ScanResult(
        findings,
        warnings,
        code.unparsed,
        code.code_findings,
        len(tests),
        repo.skipped,
        tuple(code.warnings),
    )


def _without_tests(findings: list[Finding], tests: frozenset[str]) -> list[Finding]:
    """Test code is not part of the app that people use, so its mistakes harm nobody.

    A key written in a test can still be a real one, so those stay, as something to check.
    """
    kept = []
    for finding in findings:
        if finding.path not in tests:
            kept.append(finding)
        elif finding.rule_id in KEYS:
            kept.append(replace(finding, label=Label.MANUAL_CHECK))
    return kept


def _one_per_mistake(findings: list[Finding], files: Mapping[str, str] = {}) -> list[Finding]:
    """Drop a finding if a clearer one covers the same mistake, or if a check proved it wrong."""
    findings = without_harmless(closed_doors.with_closed_doors(findings, files), files)
    # Marking any order as paid is the bigger problem than whose order it is.
    paid = {(f.path, f.line) for f in findings if f.rule_id == PAID}
    findings = [f for f in findings if not (f.rule_id == OWNER and (f.path, f.line) in paid)]
    by_file = defaultdict(list)
    for f in findings:
        if f.rule_id not in open_doors.RULES:
            by_file[f.path].append(f)
    return [
        f
        for f in findings
        if f.rule_id not in open_doors.RULES or not _covered(f, by_file[f.path], files)
    ]


def _covered(door: Finding, others: list[Finding], files: Mapping[str, str]) -> bool:
    """Did a rule already see the same mistake in the code of this door? Then that is enough."""
    same = [f.line for f in others if open_doors.covers(f, door)]
    lines = closed_doors.lines_of(door, files) if same else ()
    return any(line in lines for line in same)


def _rescan(repo: Repo, before: ScanResult, path: str) -> ScanResult:
    """Scan again after one file changed.

    Semgrep's rules look at one file at a time, so only that file needs Semgrep. Checks
    can look at the whole repo, so all of them run again.
    """
    checked = _start_checks(repo)
    # Only the whole repo shows whether this file is test code.
    changed = run_semgrep(
        replace(repo, files={path: repo.files[path]}), tests=test_files(repo) & {path}
    )
    kept = tuple(f for f in before.code_findings if f.path != path)
    unparsed = (before.unparsed - {path}) | changed.unparsed
    # Other problems of Semgrep, such as a part that did not finish, stay: only this file was
    # scanned again. "Not checked" must never turn into "nothing found".
    earlier = set(before.code_warnings) - set(parse_warnings(before.unparsed))
    new = set(changed.warnings) - set(parse_warnings(changed.unparsed))
    warnings = [*parse_warnings(unparsed), *sorted(earlier | new)]
    code = ScanResult([], warnings, unparsed, kept + changed.code_findings)
    return _add_checks(repo, code, checked())


def propose(repo: Repo, finding: Finding) -> Fix | None:
    """Ask the rule's fixer for a patch. None means no patch is known to be safe."""
    if finding.label is not Label.AUTO_FIX:
        return None
    for module in _modules(fixers):
        if finding.rule_id in module.RULES:
            fix = module.fix(repo, finding)
            return fix if fix and fix.new_text != repo.files.get(fix.path) else None
    return None


def verify(repo: Repo, before: ScanResult, finding: Finding, fix: Fix) -> tuple[ScanResult, str]:
    """Re-scan with the fix applied in memory. An empty string means it may be offered."""
    try:
        after = _rescan(repo.with_file(fix.path, fix.new_text), before, fix.path)
    except SemgrepError:
        return before, "the fixed file could not be checked"
    if fix.path in after.unparsed:
        return after, "the fixed file does not fully parse"
    if set(after.warnings) - set(before.warnings):
        return after, "the fixed repo could not be fully checked"
    # Count per rule and file, because a fix can move other findings to new lines.
    old = Counter((f.rule_id, f.path) for f in before.findings)
    new = Counter((f.rule_id, f.path) for f in after.findings)
    key = (finding.rule_id, finding.path)
    if new[key] >= old[key]:
        return after, "the finding is still there after the fix"
    if any(new[k] > old[k] for k in new):
        return after, "the fix causes a new finding"
    return after, ""
