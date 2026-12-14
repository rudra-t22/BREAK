"""Turn results into output for humans (text) or machines (JSON).

SARIF (the format GitHub code scanning reads) is planned for Phase 2.
"""

from __future__ import annotations

import json
from dataclasses import asdict

from guard.engine import Outcome, Status
from guard.models import Finding, ScanResult


def _finding_dict(f: Finding) -> dict:
    d = asdict(f)
    d["path"] = str(f.path)
    return d


def scan_text(result: ScanResult) -> str:
    if not result.findings:
        lines = ["No findings."]
    else:
        lines = []
        for f in result.findings:
            fix = "auto-fixable" if f.fixer else "manual fix"
            lines.append(f"{f.location}  {f.severity}  {f.rule_id}  ({fix})")
            lines.append(f"    {f.message}")
        lines.append(f"\n{len(result.findings)} finding(s).")
    lines += [f"warning: could not scan {e}" for e in result.errors]
    return "\n".join(lines)


def scan_json(result: ScanResult) -> str:
    return json.dumps(
        {"findings": [_finding_dict(f) for f in result.findings], "errors": result.errors},
        indent=2,
    )


def fix_text(outcomes: list[Outcome], show_diff: bool = True) -> str:
    if not outcomes:
        return "No findings, nothing to fix."
    lines = []
    for o in outcomes:
        lines.append(f"[{o.status.value.upper():8}] {o.finding.location}  {o.finding.rule_id}")
        if o.reason:
            lines += [f"           {line}" for line in o.reason.splitlines()]
        if show_diff and o.diff and o.status in (Status.FIXED, Status.PROPOSED):
            lines.append(o.diff.rstrip())
    counts = {s: sum(o.status is s for o in outcomes) for s in Status}
    lines.append("\n" + ", ".join(f"{n} {s.value}" for s, n in counts.items() if n))
    return "\n".join(lines)


def fix_json(outcomes: list[Outcome]) -> str:
    return json.dumps(
        [
            {
                "finding": _finding_dict(o.finding),
                "status": o.status.value,
                "reason": o.reason,
                "diff": o.diff,
            }
            for o in outcomes
        ],
        indent=2,
    )
