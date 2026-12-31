"""The job for the three fixers. Each offered fix is checked in ways of our own."""

from __future__ import annotations

import re
import shutil
import subprocess
from collections import Counter

import fz_oracles
from fz_job import Job

from breaksec import engine
from breaksec.diff import unified_diff
from breaksec.safety import write_file


def fix(job: Job) -> dict:
    repos = {r["id"]: fz_oracles.load(job, r["files"], r.get("tracked")) for r in job.data["repos"]}
    found, unparsed, complete = fz_oracles.scan_together(job, repos)
    offered = []  # (name, finding, fix)
    for name, repo in repos.items():
        for finding in found[name]:
            try:
                proposed = engine.propose(repo, finding)
            except Exception as error:  # noqa: BLE001
                job.crashed(f"fixer for {finding.rule_id}", error)
                continue
            if proposed:
                offered.append((name, finding, proposed))
    fixed = {
        f"{number}": repos[name].with_file(p.path, p.new_text)
        for number, (name, _, p) in enumerate(offered)
    }
    after, after_unparsed, again = fz_oracles.scan_together(job, fixed) if fixed else ({}, {}, True)
    rejected = 0
    for number, (name, finding, proposed) in enumerate(offered):
        repo, new = repos[name], fixed[f"{number}"]
        short = finding.rule_id.split(".")[-1]
        problems = _bytes_and_meaning(job, repo, finding, proposed)
        path = proposed.path
        if path in after_unparsed[f"{number}"] and path not in unparsed[name]:
            problems.append("the fixed file no longer parses")
        old = Counter((f.rule_id, f.path) for f in found[name])
        now = Counter((f.rule_id, f.path) for f in after[f"{number}"])
        if now[finding.rule_id, finding.path] >= old[finding.rule_id, finding.path]:
            problems.append("the finding is still there")
        problems += [f"a new finding appears: {key[0]}" for key in now if now[key] > old[key]]
        problems += _second_fix(finding, new, after[f"{number}"], old)
        if problems and not job.data.get("plant"):
            # Only what BREAK would really offer to the user counts.
            result = engine.ScanResult(
                found[name],
                [],
                frozenset(unparsed[name]),
                tuple(f for f in found[name] if f.end),
            )
            if engine.verify(repo, result, finding, proposed)[1]:
                rejected += 1
                continue
        for problem in problems:
            job.fail("fix", f"{short}: {problem}", f"case {name}, {finding.path}:{finding.line}")
            job.failures[-1]["repo"] = name
    skipped = []
    if not (complete and again):
        skipped = ["Semgrep did not finish"] * len(repos)
    fixers = Counter(f.rule_id.split(".")[-1] for _, f, _ in offered)
    info = {f"fixes offered, {name}": number for name, number in fixers.items()}
    info["repos without any offered fix"] = len(repos) - len({name for name, _, _ in offered})
    info["fixes that BREAK's own verify refused"] = rejected
    return {
        "offered": len(offered),
        "rejected_by_verify": rejected,
        "findings": sum(map(len, found.values())),
        "skipped": skipped,
        "info": info,
    }


def _second_fix(finding, new, after, old) -> list[str]:
    """Running the fix again must not change anything."""
    if finding.rule_id.endswith("env-not-ignored"):
        # This fixer adds lines. For the env findings that are left, it must not add them twice.
        for left in after:
            if left.rule_id == finding.rule_id:
                again = engine.propose(new, left)
                if again and again.new_text.count("# Env files hold secrets") > 1:
                    return ["a second fix adds the same lines again"]
        return []
    if old[finding.rule_id, finding.path] == 1 and engine.propose(new, finding):
        return ["a second fix changes something again"]
    return []


def _bytes_and_meaning(job: Job, repo, finding, proposed) -> list[str]:
    old = repo.files.get(proposed.path)
    new = proposed.new_text
    problems = []
    if old is not None:
        if old.startswith("\ufeff") != new.startswith("\ufeff"):
            problems.append("the byte order mark changes")
        crlf, lf = old.count("\r\n"), old.count("\n")
        new_crlf, new_lf = new.count("\r\n"), new.count("\n")
        if lf and ((crlf == lf and new_crlf != new_lf) or (not crlf and new_crlf)):
            problems.append("the line endings change")
    if _apply(old or "", unified_diff(repo, proposed.path, new)) != new:
        problems.append("the shown diff does not give the written file")
    if finding.rule_id.endswith("math-random-code"):
        problems += _range(old, finding, new)
    if proposed.path.endswith(".gitignore"):
        problems += _git_ignores(job, repo, finding, new)
    # Write it for real, and compare the bytes on the disk. The test repo is thrown away.
    write_file(repo, proposed.path, new)
    if (repo.root / proposed.path).read_bytes() != new.encode():
        problems.append("the written bytes differ from the shown fix")
    if old is None:
        (repo.root / proposed.path).unlink()
    else:
        (repo.root / proposed.path).write_bytes(old.encode())
    return problems


def _apply(old: str, diff: str) -> str:
    """Apply a unified diff, as `git apply` would."""
    if not diff:
        return old
    lines = [p + "\n" for p in old.split("\n")]
    lines[-1] = lines[-1][:-1]
    if not lines[-1]:
        lines.pop()
    out, at = [], 0
    last = None
    for line in [p + "\n" for p in diff.split("\n")[:-1]][2:]:
        if line.startswith("@@"):
            start, count = re.match(r"@@ -(\d+)(?:,(\d+))?", line).groups()
            upto = int(start) - (0 if count == "0" else 1)
            out += lines[at:upto]
            at = upto
        elif line.startswith("\\"):
            if last in {" ", "+"}:
                out[-1] = out[-1][:-1]
        else:
            last = line[0]
            if last != "+":
                at += 1
            if last != "-":
                out.append(line[1:])
    return "".join(out + lines[at:])


def _range(old: str, finding, new: str) -> list[str]:
    """randomInt(low, high) must give the same numbers as Math.floor(...Math.random()...)."""
    start = old.rfind("Math.floor", 0, finding.start + 10)
    depth, end = 0, start
    for end in range(start + len("Math.floor"), len(old)):
        depth += {"(": 1, ")": -1}.get(old[end], 0)
        if depth == 0:
            break
    expression = old[start + len("Math.floor") : end + 1]
    if start < 0 or not re.fullmatch(r"(?:Math\.random\(\)|[\d_e\s()+*.-])+", expression):
        return []
    added = re.findall(r"randomInt\((\d+), (\d+)\)", new)
    low, high = (
        eval(expression.replace("Math.random()", r), {"__builtins__": {}})  # noqa: S307 - digits
        for r in ("0", "0.999999999999")
    )
    if added and (int(added[0][0]), int(added[0][1])) != (int(low // 1), int(high // 1) + 1):
        return [f"the range changes: {added[0]} instead of {low}..{high}"]
    return []


def _git_ignores(job: Job, repo, finding, new: str) -> list[str]:
    """The reference for .gitignore is Git itself, in a fresh repo of our own."""
    git = shutil.which("git")
    folder = job.folder({})
    subprocess.run([git, "init", "-q", str(folder)], check=True, capture_output=True)  # noqa: S603

    def ignored(files: dict[str, str]) -> set[str]:
        for path, text in files.items():
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode())
        done = subprocess.run(  # noqa: S603
            [git, "-C", str(folder), "check-ignore", "--no-index", "-z", "--stdin"],
            input="\0".join(files).encode(),
            capture_output=True,
        )
        return set(done.stdout.decode().split("\0")) - {""}

    everything = {**repo.files, ".env.example": repo.files.get(".env.example", "")}
    before = ignored(everything)
    after = ignored({**everything, ".gitignore": new})
    problems = []
    if finding.path not in after:
        problems.append("Git still does not ignore the env file")
    templates = [p for p in everything if re.search(r"\.(example|sample|template)$", p)]
    if any(p in after and p not in before for p in templates):
        problems.append("Git now ignores a template")
    return problems
