"""The failures that the fuzz test found, as regression tests.

    python -m pytest tests/fuzz/test_found.py            tests the code in src
    BREAK_SRC=<folder> python -m pytest tests/fuzz/...   tests another version

A test passes when its failure no longer happens. It is an error, not a pass, if that can't be told:
the version fails a plain control scan, the input was not judged, a file did not parse, or the
mistake is not found even as written. "fails_before" says how the version before the fixes did.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fz_limits import Worker, delete_folder
from fz_shrink import check_case
from run import make_sandbox

HERE = Path(__file__).parent
FOUND = sorted((HERE / "found").glob("*.json"))


@pytest.fixture(scope="module")
def worker():
    src = Path(os.environ.get("BREAK_SRC", HERE.parents[1] / "src")).resolve(strict=True)
    sandbox = make_sandbox()
    child = Worker(src, sandbox)
    yield child
    child.stop()
    delete_folder(sandbox)


@pytest.mark.parametrize("path", FOUND, ids=lambda p: p.stem)
def test_no_longer_fails(worker: Worker, path: Path) -> None:
    case = json.loads(path.read_text("utf-8"))
    failed = check_case(worker, case)
    worker.stop()  # a fresh process for each case
    assert not failed, f"{case['cause']}: {case['detail'][:300]}"
