"""Load test cases. Used for the Builders' cases and for the Breaker's.

A case is a folder:
    vulnerable/      a small repo with the bug
    safe/            a small repo that looks similar but is fine
    expected.txt     one "path:line tNN" per finding expected in vulnerable/
    fixed/           (optional) files of vulnerable/ as they must look after the fixes
    untracked.txt    (optional) "vulnerable/path" or "safe/path" of files Git doesn't track
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path

from breaksec import checks
from breaksec.engine import _modules, _one_per_mistake
from breaksec.models import Finding, Repo
from breaksec.safety import load_repo
from breaksec.semgrep_runner import run_semgrep


@dataclass(frozen=True)
class Case:
    folder: Path
    repos: dict[str, Repo]  # "vulnerable" and "safe"
    expected: Counter[str]


def load_cases(base: Path) -> list[Case]:
    cases = []
    for expected in sorted(base.rglob("expected.txt")):
        folder = expected.parent
        untracked = folder / "untracked.txt"
        skip = set(untracked.read_text("utf-8").splitlines()) if untracked.exists() else set()
        repos = {}
        for kind in ("vulnerable", "safe"):
            repo = load_repo(folder / kind)
            tracked = frozenset(p for p in repo.files if f"{kind}/{p}" not in skip)
            repos[kind] = replace(repo, tracked=tracked)
        lines = Counter(x for x in expected.read_text("utf-8").splitlines() if x.strip())
        cases.append(Case(folder, repos, lines))
    return cases


def describe(f: Finding) -> str:
    return f"{f.path}:{f.line} {f.rule_id.split('.')[1]}"


def threats_of(case: Case) -> set[str]:
    """The threats a Builder's case is about: in its name (t02-...) or in expected.txt.

    One Builder's example code can contain another threat's bug. The Breaker's blind cases
    check that rules don't disturb each other.
    """
    return set(re.findall(r"t\d\d", f"{case.folder.name} {' '.join(case.expected)}"))


def scan_cases(cases: list[Case]) -> dict[tuple[Path, str], list[Finding]]:
    """Scan every case with a single Semgrep run, because each run takes seconds."""
    merged = {}
    for i, case in enumerate(cases):
        for kind, repo in case.repos.items():
            merged |= {f"{i}/{kind}/{p}": text for p, text in repo.files.items()}
    found = {(c.folder, kind): [] for c in cases for kind in c.repos}
    for f in run_semgrep(Repo(Path(), merged)).findings:
        i, kind, path = f.path.split("/", 2)
        found[cases[int(i)].folder, kind].append(replace(f, path=path))
    for case in cases:
        for kind, repo in case.repos.items():
            for module in _modules(checks):
                found[case.folder, kind] += module.check(repo)
            found[case.folder, kind] = _one_per_mistake(found[case.folder, kind], repo.files)
    return found
