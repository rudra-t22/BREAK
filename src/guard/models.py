"""Plain data types shared by every stage of the pipeline.

Keeping these in one small module (with no imports from the rest of guard)
means detect/, fix/, verify/ and report/ can all depend on it without
depending on each other. That is what lets us swap Semgrep for a fake
detector in tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    """One problem reported by a detector.

    Positions follow Semgrep's convention: lines and columns are 1-based,
    columns count UTF-8 *bytes* (not characters), and the end column points
    one past the last byte.
    """

    rule_id: str
    path: Path
    start_line: int
    start_col: int
    end_line: int
    end_col: int
    message: str
    severity: str = "ERROR"
    fixer: str | None = None  # name of the fixer that can repair it, if any
    cwe: str | None = None

    @property
    def location(self) -> str:
        return f"{self.path}:{self.start_line}:{self.start_col}"


@dataclass(frozen=True)
class ScanResult:
    """Everything a detector returns: findings, plus files it failed to scan.

    `errors` matters: a scanner that silently skips files it could not parse
    reports "0 problems" for code it never looked at.
    """

    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def for_file(self, path: Path) -> ScanResult:
        path = Path(path).resolve()
        return ScanResult(
            findings=[f for f in self.findings if f.path.resolve() == path],
            errors=list(self.errors),
        )
