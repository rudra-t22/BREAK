"""Run Semgrep with guard's rules and turn its JSON into Finding objects.

Two halves, kept apart on purpose:
  * `SemgrepDetector.scan` does the I/O (spawns a process).
  * `parse_semgrep_json` is a pure function: text in, Findings out.
The pure half can be tested with a saved JSON string, no Semgrep needed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from guard.models import Finding, ScanResult

RULES_DIR = Path(__file__).parent / "rules"


class SemgrepError(RuntimeError):
    """Semgrep is missing, or crashed instead of producing results."""


def find_semgrep() -> str | None:
    """Prefer the semgrep installed next to the running Python (same venv)."""
    exe = "semgrep.exe" if sys.platform == "win32" else "semgrep"
    local = Path(sys.executable).parent / exe
    if local.exists():
        return str(local)
    return shutil.which("semgrep")


class SemgrepDetector:
    def __init__(self, rules: Path = RULES_DIR, semgrep_bin: str | None = None) -> None:
        self.rules = rules
        self.semgrep_bin = semgrep_bin or find_semgrep()

    def scan(self, targets: Sequence[Path]) -> ScanResult:
        if not self.semgrep_bin:
            raise SemgrepError("semgrep not found. Install it with: pip install semgrep")
        cmd = [
            self.semgrep_bin,
            "scan",
            "--config",
            str(self.rules),
            "--json",
            "--metrics=off",  # never send telemetry about the user's code
            "--disable-version-check",
            "--quiet",
            *(str(t) for t in targets),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        # Semgrep exits 0 when the scan ran (with or without findings).
        # Anything else means it did not finish, and its output can't be trusted.
        if proc.returncode != 0:
            raise SemgrepError(f"semgrep exited {proc.returncode}:\n{proc.stderr.strip()}")
        return parse_semgrep_json(proc.stdout)


def parse_semgrep_json(raw: str) -> ScanResult:
    data = json.loads(raw)
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe")
        findings.append(
            Finding(
                rule_id=meta.get("guard-id", r["check_id"]),
                path=Path(r["path"]),
                start_line=r["start"]["line"],
                start_col=r["start"]["col"],
                end_line=r["end"]["line"],
                end_col=r["end"]["col"],
                message=" ".join(extra.get("message", "").split()),
                severity=extra.get("severity", "ERROR"),
                fixer=meta.get("guard-fixer"),
                cwe=cwe[0] if isinstance(cwe, list) else cwe,
            )
        )
    errors = [_describe_error(e) for e in data.get("errors", [])]
    findings.sort(key=lambda f: (str(f.path), f.start_line, f.start_col))
    return ScanResult(findings=findings, errors=errors)


def _describe_error(err: dict) -> str:
    where = err.get("path") or ""
    msg = err.get("message") or err.get("type") or "unknown error"
    return f"{where}: {msg}".strip(": ")
