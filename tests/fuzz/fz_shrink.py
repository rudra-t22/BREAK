"""Make a failing input as small as possible while it still fails in the same way."""

from __future__ import annotations

import time
from functools import partial

from fz_inputs import BASE
from fz_judge import judge
from fz_limits import Worker
from fz_rewrites import rewrite

TRIES, SECONDS = 400, 90  # for one input


class CannotJudge(Exception):
    """The version under test did not get as far as the rule, so this is no pass and no fail."""


CONTROL = {
    "package.json": BASE["package.json"],
    "app.py": BASE["app.py"],
    "lib/dom.js": "export function show(el, user) {\n  el.innerHTML = user.name;\n}\n",
}


def healthy(worker: Worker, plant: str | None = None) -> None:
    """The version must find two plain mistakes and a door, or no result of it means anything."""
    failures, answer = judge(worker, {"kind": "scan", "files": CONTROL, "plant": plant})
    if failures or not answer.get("findings") or not answer.get("doors"):
        raise CannotJudge(f"the version fails the control scan: {failures or answer}")
    repos = [{"id": "control", "files": CONTROL}]
    failures, answer = judge(worker, {"kind": "disguise", "repos": repos, "plant": plant})
    threats = {item.split("|")[1] for item in answer.get("found", {}).get("control", [])}
    if failures or not answer.get("complete") or not {"t01", "t11"} <= threats:
        raise CannotJudge(f"the version fails the control scan with Semgrep: {failures or answer}")


def check_case(worker: Worker, case: dict) -> bool:
    """For a saved case: does it still fail? CannotJudge if that can't be told."""
    healthy(worker, case["job"].get("plant"))
    return fails_now(worker, case["job"], case["oracle"], case["cause"], case.get("expect", {}))


def fails_now(worker: Worker, job: dict, oracle: str, cause: str, expect: dict) -> bool:
    if job["kind"] == "disguise":
        return _missed(worker, job)
    failures, answer = judge(worker, job)
    if any(f["oracle"] == oracle and f["cause"] == cause for f in failures):
        return True
    if answer["status"] != "ok" or failures or answer.get("skipped"):
        raise CannotJudge(f"the input was not judged: {failures or answer}")
    for name, wanted in expect.items():
        got = answer.get(name)
        if (got != wanted) if name == "codes" else (got or 0) < wanted:
            raise CannotJudge(f"{name} is {got}, but the case needs {wanted}")
    return False


def _missed(worker: Worker, job: dict) -> bool:
    """The finding is there in the app as written, and gone after the rewrite."""
    repo = job["repos"][0]
    path, _ = job["missed"].split("|")
    if path not in repo["files"]:
        raise CannotJudge(f"the case has no file {path}")
    other = {**repo, "id": "rewritten", "files": rewrite(repo["files"], job["rewrite"])}
    if other["files"] == repo["files"]:
        raise CannotJudge("the rewrite changes nothing")
    both = {"kind": "disguise", "repos": [repo, other], "plant": job.get("plant")}
    failures, answer = judge(worker, both)
    if failures or answer["status"] != "ok" or not answer["complete"]:
        raise CannotJudge(f"the scan did not work: {failures or answer}")
    for name in (repo["id"], "rewritten"):
        if path in answer["unparsed"][name]:
            raise CannotJudge(f"the file did not parse: {name}")
    written = answer["found"][repo["id"]].count(job["missed"])
    if not written:
        raise CannotJudge(f"the original is not found: {job['missed']}")
    return written > answer["found"]["rewritten"].count(job["missed"])


def still_fails(worker: Worker, job: dict, oracle: str, cause: str) -> bool:
    """For shrinking: a smaller input that can't be judged is no use."""
    try:
        return fails_now(worker, job, oracle, cause, {})
    except CannotJudge:
        return False


def shrink(worker: Worker, job: dict, record: dict) -> dict | None:
    """The smallest job found, or None if the failure does not come again."""
    if job["kind"] == "fix":
        job = {**job, "repos": [r for r in job["repos"] if r["id"] == record["repo"]]}
    deadline, tries = time.monotonic() + SECONDS, [0]

    def fails(candidate: dict) -> bool:
        if tries[0] >= TRIES or time.monotonic() > deadline:
            return False
        tries[0] += 1
        return still_fails(worker, candidate, record["oracle"], record["cause"])

    if not fails(job):
        return None
    if job["kind"] == "growth":
        return job  # it is already one short unit
    for name in ("commands", "damage"):
        if name in job:
            job = _part(job, job[name], partial(_put, name), fails)
    for i, argv in enumerate(job.get("commands", [])):
        job = _part(job, argv, partial(_put_command, i), fails)
    paths = list(_files(job))
    job = _part(job, paths, _keep_files, fails)
    for path in list(_files(job)):
        lines = _files(job)[path].splitlines(keepends=True)
        job = _part(job, lines, partial(_put_text, path), fails)
        if len(_files(job)[path]) <= 3000:
            job = _part(job, list(_files(job)[path]), partial(_put_text, path), fails)
    return job


def _part(job: dict, pieces: list, put, fails) -> dict:
    """Make one list inside the job smaller. put(job, pieces) gives the job with that list."""
    return put(job, _fewer(pieces, lambda fewer: fails(put(job, fewer))))


def _files(job: dict) -> dict:
    return job["repos"][0]["files"] if "repos" in job else job["files"]


def _with_files(job: dict, files: dict) -> dict:
    if "repos" not in job:
        return {**job, "files": files}
    return {**job, "repos": [{**job["repos"][0], "files": files}]}


def _put(name: str, job: dict, value: list) -> dict:
    return {**job, name: value}


def _put_command(number: int, job: dict, words: list) -> dict:
    commands = list(job["commands"])
    commands[number] = words
    return {**job, "commands": commands}


def _keep_files(job: dict, paths: list) -> dict:
    return _with_files(job, {path: _files(job)[path] for path in paths})


def _put_text(path: str, job: dict, pieces: list) -> dict:
    return _with_files(job, {**_files(job), path: "".join(pieces)})


def _fewer(items: list, fails) -> list:
    """Delta debugging: take away large pieces first, then smaller ones."""
    size = max(len(items) // 2, 1)
    while items:
        start = 0
        while start < len(items):
            smaller = items[:start] + items[start + size :]
            if fails(smaller):
                items = smaller
            else:
                start += size
        if size == 1:
            break
        size //= 2
    return items
