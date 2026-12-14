"""Shared test helpers.

`AstYamlDetector` is a tiny stand-in for Semgrep built on Python's `ast`.
The engine only needs *something* with a `.scan()` method, so engine tests
can run in milliseconds without the Semgrep binary. Tests marked
`@pytest.mark.semgrep` use the real thing.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from pathlib import Path

import pytest

from guard.detect.semgrep import find_semgrep
from guard.models import Finding, ScanResult

FIXTURES = Path(__file__).parent / "fixtures"
SAFE = {"SafeLoader", "CSafeLoader", "BaseLoader"}

requires_semgrep = pytest.mark.skipif(find_semgrep() is None, reason="semgrep not installed")


def _loader(call: ast.Call) -> str | None:
    for kw in call.keywords:
        if kw.arg == "Loader":
            return getattr(kw.value, "attr", getattr(kw.value, "id", None))
    if len(call.args) > 1:
        v = call.args[1]
        return getattr(v, "attr", getattr(v, "id", None))
    return None


def yaml_load_calls(source: str, path: Path = Path("x.py")) -> list[Finding]:
    """Findings (Semgrep-style 1-based positions) for `<name>.load(...)` calls."""
    out = []
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("load", "load_all")
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in ("yaml", "y")
            and _loader(node) not in SAFE
        ):
            out.append(
                Finding(
                    rule_id="python.unsafe-yaml-load",
                    path=path,
                    start_line=node.lineno,
                    start_col=node.col_offset + 1,
                    end_line=node.end_lineno,
                    end_col=node.end_col_offset + 1,
                    message="unsafe yaml.load",
                    fixer="yaml-safe-load",
                )
            )
    return sorted(out, key=lambda f: (f.start_line, f.start_col))


class AstYamlDetector:
    def scan(self, targets: Sequence[Path]) -> ScanResult:
        findings = []
        for t in targets:
            files = [t] if t.is_file() else sorted(t.rglob("*.py"))
            for f in files:
                findings += yaml_load_calls(f.read_text(encoding="utf-8"), f.resolve())
        return ScanResult(findings=findings)
