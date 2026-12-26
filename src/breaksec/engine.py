"""Detect findings, propose fixes, and verify each fix before a person sees it."""

from __future__ import annotations

import pkgutil
from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from importlib import import_module
from types import ModuleType

from breaksec import checks, fixers
from breaksec.models import Finding, Fix, Label, Repo, ScanResult
from breaksec.semgrep_runner import SemgrepError, parse_warnings, run_semgrep

PAID = "breaksec.t06.paid-without-proof"
OWNER = "breaksec.t02.object-by-request-id"
MAX_FINDINGS = 1_000  # more than anyone reads; a hostile file can hold many thousands


def _modules(package: ModuleType) -> Iterator[ModuleType]:
    """Import every module below a package, so adding a file is enough to register it.

    A file name that starts with "_" is a helper, not a check or fixer.
    """
    for info in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        if not info.ispkg and "._" not in info.name:
            yield import_module(info.name)


def scan(repo: Repo) -> ScanResult:
    """Run the Semgrep rules and the repo checks."""
    try:
        code = run_semgrep(repo)
    except SemgrepError as error:  # still run the checks that don't need Semgrep
        code = ScanResult([], [f"NOT CHECKED: the code rules did not finish: {error}"])
    return _add_checks(repo, code)


def _add_checks(repo: Repo, code: ScanResult) -> ScanResult:
    findings = list(code.code_findings)
    warnings = [*repo.warnings, *code.warnings]
    for module in _modules(checks):
        try:
            findings += module.check(repo)
        except Exception as error:  # a hostile file must not be able to stop the scan
            name = module.__name__.rsplit(".", 1)[-1]
            warnings.append(f"NOT CHECKED: {name} crashed ({type(error).__name__})")
    findings = _one_per_mistake(findings)
    findings.sort(key=lambda f: (f.path, f.line, f.rule_id, f.start))
    if len(findings) > MAX_FINDINGS:
        warnings.append(f"showing the first {MAX_FINDINGS} of {len(findings)} findings")
        findings = findings[:MAX_FINDINGS]
    return ScanResult(findings, warnings, code.unparsed, code.code_findings)


def _one_per_mistake(findings: list[Finding]) -> list[Finding]:
    """Drop a finding if a clearer one already covers the same mistake."""
    # A webhook that anyone can fake also marks orders as paid without proof. The rule for
    # "paid" can't know that it is looking at a webhook, because Semgrep never sees paths.
    webhooks = {f.path for f in findings if f.rule_id.startswith("breaksec.t06.webhook-")}
    findings = [f for f in findings if not (f.rule_id == PAID and f.path in webhooks)]
    # Marking any order as paid is the bigger problem than whose order it is.
    paid = {(f.path, f.line) for f in findings if f.rule_id == PAID}
    return [f for f in findings if not (f.rule_id == OWNER and (f.path, f.line) in paid)]


def _rescan(repo: Repo, before: ScanResult, path: str) -> ScanResult:
    """Scan again after one file changed.

    Semgrep's rules look at one file at a time, so only that file needs Semgrep. Checks
    can look at the whole repo, so all of them run again.
    """
    changed = run_semgrep(replace(repo, files={path: repo.files[path]}))
    kept = tuple(f for f in before.code_findings if f.path != path)
    unparsed = (before.unparsed - {path}) | changed.unparsed
    code = ScanResult([], parse_warnings(unparsed), unparsed, kept + changed.code_findings)
    return _add_checks(repo, code)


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
