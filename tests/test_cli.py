"""End-to-end through the real CLI and real Semgrep."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES, requires_semgrep

from guard.cli import main

pytestmark = [requires_semgrep, pytest.mark.semgrep]


def test_scan_exit_codes(capsys) -> None:
    assert main(["scan", str(FIXTURES / "unsafe_yaml_load" / "good.py")]) == 0
    assert main(["scan", str(FIXTURES / "unsafe_yaml_load" / "bad.py"), "--format", "json"]) == 1
    out = capsys.readouterr().out
    data = json.loads(out[out.index("{") :])
    assert len(data["findings"]) == 6


def test_fix_command(tmp_path: Path, capsys) -> None:
    shutil.copy(FIXTURES / "unsafe_yaml_load" / "bad.py", tmp_path / "bad.py")
    code = main(["fix", str(tmp_path), "--no-tests"])
    out = capsys.readouterr().out
    assert code == 1  # one finding is left for a human
    assert "5 fixed, 1 skipped" in out
    assert "+    return yaml.safe_load(f)" in out


def test_missing_path() -> None:
    assert main(["scan", "does/not/exist"]) == 2
