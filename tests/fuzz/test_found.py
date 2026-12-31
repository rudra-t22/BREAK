"""The failures that the fuzz test found, as regression tests.

    python -m pytest tests/fuzz/test_found.py            tests the code in src
    BREAK_SRC=<folder> python -m pytest tests/fuzz/...   tests another version

A test passes when its failure no longer happens. "fails_before" in each file says how the
version before the fixes did.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from fz_limits import Worker
from fz_shrink import still_fails
from run import make_sandbox

HERE = Path(__file__).parent
FOUND = sorted((HERE / "found").glob("*.json"))


@pytest.fixture(scope="module")
def worker():
    src = Path(os.environ.get("BREAK_SRC", HERE.parents[1] / "src")).resolve(strict=True)
    sandbox = make_sandbox(None)
    child = Worker(src, sandbox)
    yield child
    child.stop()
    shutil.rmtree(sandbox, ignore_errors=True)


@pytest.mark.parametrize("path", FOUND, ids=lambda p: p.stem)
def test_no_longer_fails(worker: Worker, path: Path) -> None:
    case = json.loads(path.read_text("utf-8"))
    failed = still_fails(worker, case["job"], case["oracle"], case["cause"])
    worker.stop()  # a fresh process for each case
    assert not failed, f"{case['cause']}: {case['detail'][:300]}"
