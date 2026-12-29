"""Check every Builder's rule against its own cases in tests/rules/."""

import re
from pathlib import Path

import pytest
from cases import describe, load_cases, scan_cases, threats_of

from breaksec import semgrep_runner
from breaksec.cli import fix_repo
from breaksec.engine import propose
from breaksec.models import Repo
from breaksec.safety import load_repo
from breaksec.semgrep_runner import run_semgrep

BASE = Path(__file__).parents[1] / "rules"
CASES = load_cases(BASE)
IDS = [c.folder.relative_to(BASE).as_posix() for c in CASES]


@pytest.fixture(scope="module")
def found():
    return scan_cases(CASES)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_finds_exactly_the_expected_lines(case, found):
    lines = [describe(f) for f in found[case.folder, "vulnerable"]]
    ours = [line for line in lines if line.split()[1] in threats_of(case)]
    assert sorted(ours) == sorted(case.expected.elements())


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_quiet_on_safe_code(case, found):
    lines = [describe(f) for f in found[case.folder, "safe"]]
    assert [line for line in lines if line.split()[1] in threats_of(case)] == []


def test_a_large_repo_gives_the_same_findings(monkeypatch):
    """Repos are scanned in parts, and most rules see only the files with certain words."""
    results = []
    for needed, size in (({}, 10**9), (semgrep_runner.NEEDED, 50_000)):  # all files, then parts
        monkeypatch.setattr(semgrep_runner, "NEEDED", needed)
        monkeypatch.setattr(semgrep_runner, "PART_BYTES", size)
        monkeypatch.setattr(semgrep_runner, "SMALL_PART_BYTES", size)
        found = scan_cases(CASES)
        results.append({key: sorted(map(describe, value)) for key, value in found.items()})
    assert results[0] == results[1]


def test_every_finding_is_complete(found):
    for f in (f for findings in found.values() for f in findings):
        assert re.fullmatch(r"breaksec\.t\d\d\.[a-z0-9-]+", f.rule_id)
        assert f.message and f.guidance and f.cwe.startswith("CWE-") and f.owasp


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_fixes_give_the_expected_files(case):
    if not (case.folder / "fixed").is_dir():
        pytest.skip("this case has no fix")
    fixed, _ = fix_repo(case.repos["vulnerable"], approve=lambda _: True, write=False)
    changed = {p: t for p, t in fixed.files.items() if case.repos["vulnerable"].files.get(p) != t}
    assert changed == load_repo(case.folder / "fixed").files


def test_attacks_from_the_second_review():
    """2-M3: long text silenced the rule. 2-L3: a huge number crashed the fixer."""
    sanitizer = (
        "function sanitizeHtml(html) {\n"
        "  const unused = 'LONG';\n"
        "  return html.replace(/<script>/g, '');\n"
        "}\n"
        "el.innerHTML = sanitizeHtml(comment);\n"
    )
    code = f"const loginCode = Math.floor(Math.random() * {'9' * 400});\n"
    package = '{"dependencies": {"next": "16.5.3"}}'
    files = {
        "a.js": sanitizer.replace("LONG", ("[" * 900 + "]" * 900) * 60),
        "b.js": sanitizer.replace("LONG", "[" * 60_000),
        "app/api/route.ts": code,
        "package.json": package,
    }
    repo = Repo(Path(), files)
    result = run_semgrep(repo)
    findings = {f.path: f for f in result.findings}
    assert findings["a.js"].rule_id == "breaksec.t11.weak-sanitizer"
    # Our limit for nested code also counts brackets in text. Skipping is fine, silence isn't.
    assert result.unparsed == {"b.js"}
    assert result.warnings
    assert propose(repo, findings["app/api/route.ts"]) is None
