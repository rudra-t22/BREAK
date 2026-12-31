"""Plant one small fault for each rule, and see that the rule notices it."""

from __future__ import annotations

from fz_inputs import BASE
from fz_judge import judge
from fz_limits import Worker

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
    return results
