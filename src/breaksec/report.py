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
    parts = [finding_text(f) for f in result.findings]
    parts += [f"warning: {printable_name(w)}" for w in result.warnings]
    parts.append(f"{len(result.findings)} finding(s). {DISCLAIMER}")
    return "\n".join(parts)


def as_json(result: ScanResult) -> str:
    data = {
        "findings": [asdict(f) for f in result.findings],
        "warnings": result.warnings,
        "note": DISCLAIMER,
    }
    return json.dumps(data, indent=2)
