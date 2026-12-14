"""The fix -> verify -> keep/rollback loop, on small throwaway repos.

These use the fast AST detector from conftest, and the real pytest as the
repo's test command.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from conftest import AstYamlDetector

from guard.engine import BaselineTestsFailing, Status, fix_repo

TEST_CMD = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"]

APP = """\
import yaml


def load_config(path):
    with open(path) as f:
        return yaml.load(f, Loader=yaml.FullLoader)
"""


def make_repo(tmp_path: Path, test_body: str) -> Path:
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "app.py").write_text(APP)
    (tmp_path / "test_app.py").write_text("from app import load_config\n\n" + test_body)
    return tmp_path


PLAIN_CONFIG_TEST = r"""
def test_config(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("name: demo\nport: 8080\n")
    assert load_config(p) == {"name": "demo", "port": 8080}
"""

# This app *depends* on the unsafe behaviour: it loads a Python tuple from YAML.
# safe_load refuses that tag, so the "fix" would break the app.
PYTHON_TAG_TEST = r"""
def test_config(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("point: !!python/tuple [1, 2]\n")
    assert load_config(p) == {"point": (1, 2)}
"""


def test_fix_is_kept_when_verified(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, PLAIN_CONFIG_TEST)
    outcomes, baseline = fix_repo(repo, AstYamlDetector(), TEST_CMD)
    assert baseline is not None and baseline.passed
    [o] = outcomes
    assert o.status is Status.FIXED, o.reason
    assert "yaml.safe_load(f)" in (repo / "app.py").read_text()
    assert "+        return yaml.safe_load(f)" in o.diff


def test_fix_is_rolled_back_when_tests_break(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, PYTHON_TAG_TEST)
    outcomes, _ = fix_repo(repo, AstYamlDetector(), TEST_CMD)
    [o] = outcomes
    assert o.status is Status.REJECTED
    assert "tests failed" in o.reason
    assert (repo / "app.py").read_text() == APP  # file restored byte-for-byte


def test_refuses_to_start_if_tests_already_fail(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "def test_broken():\n    assert False\n")
    with pytest.raises(BaselineTestsFailing):
        fix_repo(repo, AstYamlDetector(), TEST_CMD)
    assert (repo / "app.py").read_text() == APP


def test_dry_run_writes_nothing(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, PLAIN_CONFIG_TEST)
    outcomes, baseline = fix_repo(repo, AstYamlDetector(), TEST_CMD, dry_run=True)
    assert baseline is None
    assert [o.status for o in outcomes] == [Status.PROPOSED]
    assert (repo / "app.py").read_text() == APP


def test_rescan_rejects_fix_that_does_not_resolve_finding(tmp_path: Path, monkeypatch) -> None:
    """A buggy fixer that changes code but leaves the problem must be rejected."""
    from guard.fix import FIXERS

    class BadFixer:
        name = "yaml-safe-load"

        def apply(self, source, finding):
            return source.replace("FullLoader)", "FullLoader)  # fixed!")

    monkeypatch.setitem(FIXERS, "yaml-safe-load", BadFixer())
    repo = make_repo(tmp_path, PLAIN_CONFIG_TEST)
    [o], _ = fix_repo(repo, AstYamlDetector(), TEST_CMD)
    assert o.status is Status.REJECTED
    assert "not resolved" in o.reason
    assert (repo / "app.py").read_text() == APP
