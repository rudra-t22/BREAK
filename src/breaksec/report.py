"""Print findings as text or JSON.

Reports never quote the matched code, because it may contain a secret.
"""

from __future__ import annotations

import json
from dataclasses import asdict

from breaksec.models import Finding, ScanResult
from breaksec.safety import printable, printable_name

DISCLAIMER = "BREAK looks for specific known mistakes. A clean result does not mean secure."


def finding_text(f: Finding) -> str:
    return (
        f"{printable_name(f.path)}:{f.line}  [{f.label}] {f.rule_id}\n"
        f"    {printable(f.message)}\n"
        f"    What to do: {printable(f.guidance)}\n"
        f"    {f.cwe} | {f.owasp}\n"
    )


def as_text(result: ScanResult) -> str:
    return "\n".join([*(finding_text(f) for f in result.findings), footer(result)])


def footer(result: ScanResult) -> str:
    """Warnings and the total. Every command prints this, so nothing is skipped silently."""
    lines = [f"warning: {printable_name(w)}" for w in result.warnings]
    if result.warnings:
        lines.append("INCOMPLETE: some things were not checked. See the warnings above.")
    lines.append(f"{len(result.findings)} finding(s). {DISCLAIMER}")
    return "\n".join(lines)


def as_json(result: ScanResult) -> str:
    data = {
        "findings": [asdict(f) for f in result.findings],
        "warnings": result.warnings,
        "note": DISCLAIMER,
    }
    return json.dumps(data, indent=2)
