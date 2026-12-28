"""Print findings as text or JSON.

Reports never quote the matched code, because it may contain a secret.
"""

from __future__ import annotations

import json
from dataclasses import asdict

from breaksec.models import Finding, ScanResult
from breaksec.safety import printable, printable_name

# Threat number -> a short name for people
TITLES = {
    "t01": "Admin page or action without a check",
    "t02": "Data opened by an id from the request",
    "t03": "Secret key where others can see it",
    "t04": "Price decided by the customer",
    "t05": "Quantity can be negative",
    "t06": "Payment that can be faked",
    "t07": "Code that can be used twice",
    "t08": "User can make themselves an admin",
    "t09": "Guessable login code",
    "t10": "Prompt injection",
    "t11": "Unsafe HTML (XSS)",
    "t12": "Unsafe file upload",
    "t13": "Secret file and Git",
    "t14": "Database open to everyone",
}
# Rules that need a clearer name than their threat has
RULE_TITLES = {
    "breaksec.t13.env-file-tracked": "Secret file is saved in Git",
    "breaksec.t13.env-not-ignored": "Secret file is not in .gitignore",
}
DISCLAIMER = "BREAK looks for specific known mistakes. A clean result does not mean secure."


def title(f: Finding) -> str:
    return RULE_TITLES.get(f.rule_id) or TITLES.get(f.rule_id.split(".")[1], f.rule_id)


def finding_text(f: Finding) -> str:
    return (
        f"{printable_name(f.path)}:{f.line}  [{f.label}] {f.rule_id}\n"
        f"    {printable(f.message)}\n"
        f"    What to do: {printable(f.guidance)}\n"
        f"    {f.cwe} | {f.owasp}\n"
    )


def as_text(result: ScanResult, details: bool = False) -> str:
    """One line per finding, or with `details` also what is wrong and what to do."""
    if details:
        return "\n".join([*(finding_text(f) for f in result.findings), footer(result)])
    lines = [
        f"{printable_name(f.path)}:{f.line}  [{f.label}] {f.rule_id}  {title(f)}"
        for f in result.findings
    ]
    if lines:
        lines.append("\nAdd --details to see what each one means and how to fix it.")
    return "\n".join([*lines, footer(result)])


def footer(result: ScanResult) -> str:
    """Warnings and the total. Every command prints this, so nothing is skipped silently."""
    lines = [f"warning: {printable_name(w)}" for w in result.warnings]
    if result.test_files:
        lines.append(about_tests(result))
    if result.warnings:
        lines.append("INCOMPLETE: some things were not checked. See the warnings above.")
    lines.append(f"{len(result.findings)} finding(s). {DISCLAIMER}")
    return "\n".join(lines)


def about_tests(result: ScanResult) -> str:
    number = result.test_files
    return f"{number} test file(s) were searched for secret keys only: visitors never run them."


def as_json(result: ScanResult) -> str:
    data = {
        "findings": [asdict(f) for f in result.findings],
        "warnings": result.warnings,
        "test_files": result.test_files,
        "note": DISCLAIMER,
    }
    return json.dumps(data, indent=2)
