"""Plant one small fault for each rule, and see that the rule notices it."""

from __future__ import annotations

import json
from pathlib import Path

from fz_inputs import BASE
from fz_judge import judge
from fz_limits import Worker
from fz_shrink import CannotJudge, check_case

FOUND = Path(__file__).parent / "found"

CLEAN = {"package.json": BASE["package.json"], ".env": BASE[".env"]}
BROKEN = {**CLEAN, "bad.py": "def (:\n"}
DOM = {
    "package.json": BASE["package.json"],
    "lib/dom.js": "export function show(el, user) {\n  el.innerHTML = user.name;\n}\n",
}
REPOS = [{"id": "planted", "files": DOM}]
PLANTS = {
    # fault: (the job, the rule that must notice it)
    "crash": ({"kind": "scan", "files": CLEAN}, "crash"),
    "died": ({"kind": "scan", "files": CLEAN}, "crash"),
    "hang": ({"kind": "scan", "files": CLEAN, "limit": 8}, "hang"),
    "memory": ({"kind": "scan", "files": CLEAN}, "memory"),
    "slow": (
        {
            "kind": "growth",
            "path": "a.ts",
            "prefix": "",
            "unit": "a;\n",
            "suffix": "",
            "files": {},
            "sizes": (90_000, 180_000),
        },
        "growth",
    ),
    "silence": ({"kind": "scan", "files": BROKEN}, "silence"),
    "output": ({"kind": "scan", "files": CLEAN}, "output"),
    "secret": ({"kind": "scan", "files": CLEAN}, "output"),
    "determinism": ({"kind": "scan", "files": CLEAN}, "determinism"),
    "hides": (
        {
            "kind": "cli",
            # two findings, as one of them is dismissed during the setup
            "files": {".env": BASE[".env"], "firestore.rules": BASE["firestore.rules"]},
            "damage": [("editing", "replace", "x")],
            "commands": [["dismissed"]],
        },
        "silence",
    ),
    "network": ({"kind": "scan", "files": CLEAN}, "sandbox"),
    "outside": ({"kind": "scan", "files": CLEAN}, "sandbox"),
    "fix-syntax": ({"kind": "fix", "repos": REPOS}, "fix"),
    "fix-nothing": ({"kind": "fix", "repos": REPOS}, "fix"),
    "fix-crlf": ({"kind": "fix", "repos": REPOS}, "fix"),
    "fix-finding": ({"kind": "fix", "repos": REPOS}, "fix"),
}


def selftest(worker: Worker) -> dict[str, str]:
    """fault -> what the rule said, or "NOT NOTICED"."""
    results = {}
    for plant, (job, oracle) in PLANTS.items():
        failures, _ = judge(worker, {**job, "plant": plant})
        causes = [f["cause"] for f in failures if f["oracle"] == oracle]
        results[plant] = causes[0] if causes else "NOT NOTICED"
        worker.stop()
    # "missed" is judged by comparing two scans, as the disguise target does.
    repos = [{"id": "planted", "files": CLEAN}]
    _, clean = judge(worker, {"kind": "disguise", "repos": repos})
    _, planted = judge(worker, {"kind": "disguise", "repos": repos, "plant": "missed"})
    noticed = len(planted["found"]["planted"]) < len(clean["found"]["planted"])
    results["missed"] = "a finding is missing" if noticed else "NOT NOTICED"
    worker.stop()
    return {**results, **_cannot_judge(worker)}


def _cannot_judge(worker: Worker) -> dict[str, str]:
    """A saved case must never pass when the version under test could not be judged."""
    saved = [json.loads(path.read_text("utf-8")) for path in sorted(FOUND.glob("*.json"))]
    missed = next(c for c in saved if c["cause"] == "rename: t05 is no longer found")
    silent = next(c for c in saved if c["oracle"] == "silence")

    def with_job(case: dict, **changes: object) -> dict:
        return {**case, "job": {**case["job"], **changes}}

    repo = missed["job"]["repos"][0]
    path = missed["job"]["missed"].split("|")[0]
    safe = {
        **repo,
        "files": {path: "export function f(r) {\n  const body = r;\n  return body;\n}\n"},
    }
    broken = {
        **repo,
        "files": {path: "export function f(r) {\n  const body = r;\n  return ((( `\n"},
    }
    cases = {
        # planted: (the saved cases to try, what the refusal to judge must say)
        "scan always raises": (
            [with_job(missed, plant="scan-raises"), with_job(silent, plant="scan-raises")],
            "control scan",
        ),
        "never finds anything": (
            [with_job(missed, plant="finds-nothing"), with_job(silent, plant="finds-nothing")],
            "control scan",
        ),
        "original not found": ([with_job(missed, repos=[safe])], "original is not found"),
        "file does not parse": ([with_job(missed, repos=[broken])], "did not parse"),
    }
    results = {}
    for name, (planted, reason) in cases.items():
        said = []
        for case in planted:
            try:
                check_case(worker, case)
            except CannotJudge as error:
                if reason in str(error):
                    said.append(str(error)[:90])
            worker.stop()
        results[name] = said[0] if len(said) == len(planted) else "NOT NOTICED"
    return results
