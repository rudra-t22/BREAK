"""Parsing Semgrep's JSON, using a saved sample instead of running Semgrep."""

from __future__ import annotations

import json
from pathlib import Path

from guard.detect.semgrep import parse_semgrep_json

SAMPLE = {
    "results": [
        {
            "check_id": "src.guard.detect.rules.python.unsafe-yaml-load",
            "path": "app/config.py",
            "start": {"line": 3, "col": 5, "offset": 49},
            "end": {"line": 3, "col": 14, "offset": 58},
            "extra": {
                "message": "yaml.load() with an\n unsafe Loader",
                "severity": "ERROR",
                "metadata": {
                    "guard-id": "python.unsafe-yaml-load",
                    "guard-fixer": "yaml-safe-load",
                    "cwe": ["CWE-502: Deserialization of Untrusted Data"],
                },
            },
        }
    ],
    "errors": [{"type": "Syntax error", "path": "broken.py", "message": "invalid syntax"}],
}


def test_parses_findings_and_uses_stable_id() -> None:
    result = parse_semgrep_json(json.dumps(SAMPLE))
    [f] = result.findings
    assert f.rule_id == "python.unsafe-yaml-load"  # from metadata, not the path-based check_id
    assert f.fixer == "yaml-safe-load"
    assert (f.path, f.start_line, f.start_col, f.end_col) == (Path("app/config.py"), 3, 5, 14)
    assert f.message == "yaml.load() with an unsafe Loader"
    assert f.cwe.startswith("CWE-502")


def test_surfaces_scan_errors() -> None:
    result = parse_semgrep_json(json.dumps(SAMPLE))
    assert result.errors == ["broken.py: invalid syntax"]


def test_empty_output() -> None:
    assert parse_semgrep_json('{"results": [], "errors": []}').findings == []
