"""Prove the before and after on the demo app, which is our own trusted code.

tests/*.feature.test.ts must pass before and after BREAK's fixes.
tests/*.exploit.test.ts must pass before (the bug is real) and fail after.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from breaksec.cli import fix_repo
from breaksec.safety import load_repo

_HERE = str(Path(__file__).parents[2])
# Vitest loads itself twice, and fails, if Windows says c:\\ in one place and C:\\ in another.
DEMO = Path(_HERE[0].upper() + _HERE[1:]) / "demo"
VITEST = DEMO / "node_modules" / "vitest" / "vitest.mjs"
AFTER = DEMO / ".after"  # inside demo/, so that it finds demo/node_modules
EXPLOITS = sorted(p.name for p in (DEMO / "tests").glob("*.exploit.test.*"))


def run_tests(folder):
    """Run Vitest and return {test file name: passed}."""
    report = folder / ".vitest" / "report.json"
    report.unlink(missing_ok=True)  # never read results left over from an earlier run
    cmd = [shutil.which("node"), str(VITEST), "run", "--reporter=json", f"--outputFile={report}"]
    proc = subprocess.run(cmd, cwd=folder, capture_output=True, encoding="utf-8", timeout=120)
    assert report.exists(), proc.stdout + proc.stderr
    results = json.loads(report.read_text("utf-8"))["testResults"]
    # A file that crashes has no assertions. That must not count as "exploit failed".
    assert all(r["assertionResults"] for r in results), proc.stdout
    return {Path(r["name"]).name: r["status"] == "passed" for r in results}


@pytest.mark.skipif(not VITEST.exists(), reason="run `npm ci` in demo/ first")
@pytest.mark.skipif(not EXPLOITS, reason="no exploit tests yet")
def test_demo_before_and_after():
    before = run_tests(DEMO)
    assert all(before.values()), before

    repo = load_repo(DEMO)
    fixed, _ = fix_repo(repo, approve=lambda _: True, write=False)
    shutil.rmtree(AFTER, ignore_errors=True)
    try:
        for path, text in fixed.files.items():
            target = AFTER / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode())
        after = run_tests(AFTER)
    finally:
        shutil.rmtree(AFTER, ignore_errors=True)
    assert after == {name: ".exploit." not in name for name in before}
