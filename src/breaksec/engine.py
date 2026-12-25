"""Detect findings, propose fixes, and verify each fix before a person sees it."""

from __future__ import annotations

import pkgutil
from collections import Counter
from collections.abc import Iterator
from importlib import import_module
from types import ModuleType

from breaksec import checks, fixers
from breaksec.models import Finding, Fix, Label, Repo, ScanResult
from breaksec.semgrep_runner import run_semgrep


def _modules(package: ModuleType) -> Iterator[ModuleType]:
    """Import every module below a package, so adding a file is enough to register it."""
    for info in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        if not info.ispkg:
            yield import_module(info.name)


def scan(repo: Repo) -> ScanResult:
    """Run the Semgrep rules and the repo checks."""
    result = run_semgrep(repo)
    findings = list(result.findings)
    for module in _modules(checks):
        findings += module.check(repo)
    findings.sort(key=lambda f: (f.path, f.line, f.rule_id, f.start))
    return ScanResult(findings, [*repo.warnings, *result.warnings], result.unparsed)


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
    after = scan(repo.with_file(fix.path, fix.new_text))
    # Count per rule and file, because a fix can move other findings to new lines.
    old = Counter((f.rule_id, f.path) for f in before.findings)
    new = Counter((f.rule_id, f.path) for f in after.findings)
    key = (finding.rule_id, finding.path)
    if new[key] >= old[key]:
        return after, "the finding is still there after the fix"
    if any(new[k] > old[k] for k in new):
        return after, "the fix causes a new finding"
    if fix.path in after.unparsed:
        return after, "the fixed file does not fully parse"
    return after, ""
