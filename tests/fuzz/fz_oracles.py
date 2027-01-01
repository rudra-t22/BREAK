"""The jobs, and the rules that say what counts as a failure.

Only a few public functions of BREAK are used, so that the same test fits older and newer
versions. Where BREAK would start Semgrep or new processes, the fast jobs replace that with
direct calls; the "real" job runs the whole command unchanged.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import time
from importlib import import_module
from pathlib import Path

import fz_hook
import fz_plants
from fz_job import SECRET, Job, not_run, peak_memory, python_cannot_read

import breaksec.doors
from breaksec import engine, semgrep_runner
from breaksec.models import Repo, ScanResult

REAL = {
    "semgrep": engine.run_semgrep,
    "engine_checks": engine.run_checks,
    "door_checks": breaksec.doors.run_checks,
}
semgrep_runner._process_count = lambda: 1  # the parent already runs three jobs at once
MAX_FILE_BYTES = 1_000_000


def run(data: dict) -> dict:
    job = Job(data)
    kind = data["kind"]
    fz_hook.VIOLATIONS.clear()
    engine.run_semgrep = REAL["semgrep"]
    engine.run_checks, breaksec.doors.run_checks = REAL["engine_checks"], REAL["door_checks"]
    if kind in {"scan", "cli", "growth"}:
        engine.run_semgrep = lambda repo, tell=None, tests=None: ScanResult([], [])
    if kind != "real":
        engine.run_checks = breaksec.doors.run_checks = _checks_here(job)
    undo = fz_plants.apply(data.get("plant"), job)
    try:
        extra = import_module("fz_fix").fix(job) if kind == "fix" else JOBS[kind](job)
    except Exception as error:  # noqa: BLE001 - BREAK let it through, so it is a crash
        job.crashed(kind, error)
        extra = {"skipped": ["BREAK raised, so the other rules did not run"]}
    finally:
        undo()
        job.clean()
    for violation in fz_hook.VIOLATIONS:
        job.fail("sandbox", violation.split(":")[0], violation)
    return {"failures": job.failures, **(extra or {})}


def _checks_here(job: Job):
    """Like check_runner.run_checks, but in this process, so that no new ones are started."""

    def run_checks(repo: Repo, names: list[str]):
        findings, warnings = [], []
        for name in names:
            short = name.rsplit(".", 1)[-1]
            try:
                module = import_module(name)
                findings += module.check(repo)
                if hasattr(module, "not_checked"):
                    warnings += module.not_checked(repo)
            except Exception as error:  # noqa: BLE001 - that is what we look for
                job.crashed(short, error)
                warnings.append(f"NOT CHECKED: {short} crashed ({type(error).__name__})")
        return findings, warnings

    return run_checks


def load(job: Job, files: dict[str, str], tracked: list[str] | None = None) -> Repo:
    from dataclasses import replace

    from breaksec.safety import load_repo

    repo = load_repo(job.folder(files))
    return replace(repo, tracked=frozenset(repo.files if tracked is None else tracked))


def unreadable(files: dict[str, str]) -> list[str]:
    """Files that BREAK can't read, so it must say so."""
    paths = []
    for path, text in files.items():
        name = path.rsplit("/", 1)[-1].lower()
        python = name.endswith(".py")
        wanted = python or name.endswith((".js", ".ts", ".tsx", ".jsx", ".sql", ".rules", ".env"))
        if not wanted or set(path.split("/")) & {".git", "node_modules", ".next", ".venv"}:
            continue
        data = text.encode("latin-1")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            paths.append(path)
            continue
        if len(data) > MAX_FILE_BYTES or (python and python_cannot_read(data)):
            paths.append(path)
    return paths


def _mentioned(path: str, warnings: list[str]) -> bool:
    name = path.rsplit("/", 1)[-1]
    return any(name in w or path in w for w in warnings)


def _screen():
    from rich.console import Console

    from breaksec.ui import Screen

    text = io.StringIO()
    return Screen(True, Console(file=text, force_terminal=False, width=100)), text


def _look(job: Job, repo: Repo):
    """Scan and list the doors, print everything in every way, and check what was printed."""
    from breaksec.prompt import as_prompt
    from breaksec.report import as_json, doors_as_json

    result = engine.scan(repo)
    doors, door_warnings = breaksec.doors.find_doors(repo)
    screen, text = _screen()
    with contextlib.redirect_stdout(text):
        screen.result(result, repo.root.name, len(repo.files), 1.0, "details")
        screen.doors(doors, door_warnings, repo.root.name)
    outputs = {
        "text": text.getvalue(),
        "json": as_json(result) + doors_as_json(doors, door_warnings),
        "prompt": as_prompt(result.findings),
    }
    for channel, output in outputs.items():
        job.output(channel, output)
    signature = repr((result.findings, result.warnings, doors, door_warnings))
    return result, doors, door_warnings, signature.replace(repo.root.name, "REPO")


def scan_job(job: Job) -> dict:
    files = job.data["files"]
    repo = load(job, files)
    result, doors, door_warnings, signature = _look(job, repo)
    skipped = []
    if not repo.files and not unreadable(files):
        skipped.append("BREAK read no file of this input")
    if any(map(not_run, result.warnings + door_warnings)):
        skipped.append("a part of BREAK did not run")
    for line in result.warnings + door_warnings:
        if "crashed (" in line:
            job.fail("crash", line)
    if _look(job, repo)[3] != signature:
        job.fail("determinism", "two runs differ")
    for path in unreadable(files):
        kind = Path(path).suffix or path
        if not _mentioned(path, result.warnings):
            job.fail("silence", f"scan says nothing about an unreadable {kind} file", path)
        text = files[path]  # an app with a route, so doors has something to say about it
        routes = ("import Flask" in text or "import FastAPI" in text) and "@app." in text
        if path.endswith(".py") and routes and not _mentioned(path, door_warnings):
            job.fail("silence", "doors says nothing about an unreadable .py file", path)
    import hashlib

    return {
        "signature": hashlib.sha256(signature.encode()).hexdigest(),
        "findings": len(result.findings),
        "doors": len(doors),
        "skipped": skipped[:1],
        "info": {
            "inputs with a finding": int(bool(result.findings)),
            "inputs with an unread file": int(any("skipped" in w for w in repo.warnings)),
        },
    }


def _run_command(argv: list[str], folder: Path) -> tuple[int, str, str]:
    done = subprocess.run(  # noqa: S603 - our own Python and a list of arguments
        [sys.executable, "-P", "-m", "breaksec", *argv],
        cwd=folder,
        capture_output=True,
        input=b"",
        timeout=job_seconds,
    )
    return (
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
    )


job_seconds = 300


def _judge_command(job: Job, code: int, out: str, err: str) -> None:
    if code not in {0, 1, 2}:
        job.fail("crash", f"exit code {code}", err[-500:])
    for sign in ("internal error", "Traceback (most recent call last)"):
        if sign in err:
            job.fail("crash", err[err.index(sign) :].split("\n")[0], err[-500:])
    for line in (out + err).split("\n"):
        if "crashed (" in line:
            job.fail("crash", line.strip(' ",'))
    for sign in ("write outside the fuzz folder", "network: socket"):
        if sign in err:
            job.fail("sandbox", sign, err[-500:])
    job.output("stdout", out)
    job.output("stderr", err)


def real_job(job: Job) -> dict:
    """The command as a user runs it, with Semgrep."""
    global job_seconds
    job_seconds = job.data["seconds"]
    files, argv = job.data["files"], job.data["argv"]
    folder = job.folder(files)
    code, out, err = _run_command(argv, folder)
    _judge_command(job, code, out, err)
    if code == 0:
        for path in unreadable(files):
            if not _mentioned(path, [out, err]):
                kind = Path(path).suffix or path
                job.fail("silence", f"{argv[0]} ends with 0 and says nothing: {kind}", path)
    if job.data.get("twice"):
        again = _run_command(argv, folder)
        if _steady(again) != _steady((code, out, err)):
            job.fail("determinism", f"two runs of {argv[0]} differ")
    skipped = []
    if code == 2 and err.startswith("breaksec:"):
        skipped.append("BREAK refused to scan")
    elif not_run(out + err):
        skipped.append("a part of BREAK did not run")
    return {"code": code, "skipped": skipped}


def _steady(answer: tuple[int, str, str]) -> tuple:
    """Without what may differ between two runs: the time that the scan took."""
    return answer[0], re.sub(r"\d+(\.\d+)? ?s(econds)?\b", "", answer[1]), answer[2]


def _main(job: Job, argv: list[str]) -> tuple[int, str, str]:
    from breaksec import cli

    # Real text streams, as BREAK changes how they encode.
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline="")
    err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline="")
    stdin, sys.stdin = sys.stdin, io.StringIO(job.data.get("stdin", ""))
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as stop:
                code = stop.code if isinstance(stop.code, int) else 2
    except Exception as error:  # noqa: BLE001 - it came out of main(), so a user would see it
        job.crashed(f"main {argv[:1]}", error)
        code = 2
    finally:
        sys.stdin = stdin
    texts = []
    for stream in (out, err):
        stream.flush()
        texts.append(stream.buffer.getvalue().decode("utf-8", "replace"))
    return code, texts[0], texts[1]


def cli_job(job: Job) -> dict:
    """Command-line arguments, and damaged saved data. main() is called in this process."""
    import shutil

    data_folder = Path(os.environ["LOCALAPPDATA"]) / "breaksec-data"
    shutil.rmtree(data_folder, ignore_errors=True)
    folder = job.folder(job.data["files"])
    os.chdir(folder)
    before, skipped = None, []
    if damage := job.data.get("damage"):
        code, out, _ = _main(job, ["scan", "--format", "json"])
        before = json.loads(out)["findings"]
        _, out, _ = _main(job, ["scan", "--plain", "--details"])
        ids = re.findall(r"\[([0-9a-f]{8})\]", out)  # not labels such as [detect-only]
        if ids:
            _main(job, ["dismiss", ids[0], "--reason", "a test"])
        # Without saved data where we look for it, damage would change nothing.
        if not before or not (data_folder / "dismissals.dat").is_file():
            skipped.append("the saved data could not be set up")
        changed = [_damage(data_folder, *entry) for entry in damage]
        if not skipped and not any(changed):
            skipped.append("the damage changed nothing")
    codes = []
    for argv in job.data["commands"]:
        code, out, err = _main(job, argv)
        codes.append(code)
        _judge_command(job, code, out, err)
    if before is not None:
        code, out, err = _main(job, ["scan", "--format", "json"])
        _judge_command(job, code, out, err)
        if code != 2 or out:
            after = json.loads(out)
            hidden = len(before) - len(after["findings"])
            warned = err or any("dismiss" in w.lower() for w in after["warnings"])
            # One finding may be hidden: the one that we dismissed, if its record is intact.
            if hidden > 1 or (hidden == 1 and not after["dismissed"] and not warned):
                job.fail("silence", "damaged saved data hides findings", f"{hidden} hidden")
    info = {f"exit code {code}": codes.count(code) for code in set(codes)}
    return {"codes": codes, "skipped": skipped, "info": info}


def _damage(folder: Path, name: str, how: str, payload: str) -> bool:
    """Change the saved data. Was there anything to change?"""
    changed = False
    folder.mkdir(parents=True, exist_ok=True)
    matches = sorted(folder.glob(name)) or ([folder / name] if "*" not in name else [])
    extra = payload.encode("latin-1")
    for target in matches:
        old = target.read_bytes() if target.is_file() else b""
        if target.is_file():
            target.unlink()
        changed = changed or how != "delete" or bool(old)
        if how == "folder":
            target.mkdir(exist_ok=True)
        elif how != "delete" and not target.is_dir():
            middle = len(old) // 2
            new = {
                "replace": extra,
                "cut": old[:middle],
                "insert": old[:middle] + extra + old[middle:],
                "append": old + extra,
                "flip": old[:middle] + bytes([old[middle] ^ 1]) + old[middle + 1 :]
                if old
                else extra,
                "huge": extra * (3_000_000 // max(len(extra), 1)),
            }[how]
            target.write_bytes(new)
    return changed


def disguise_job(job: Job) -> dict:
    """Scan many small apps with one run of Semgrep, and count the findings of each."""
    repos = {r["id"]: load(job, r["files"], r.get("tracked")) for r in job.data["repos"]}
    found, unparsed, complete = scan_together(job, repos)
    return {
        "complete": complete,
        "found": {
            name: sorted(f"{f.path}|{f.rule_id.split('.')[1]}" for f in findings)
            for name, findings in found.items()
        },
        "unparsed": {name: sorted(paths) for name, paths in unparsed.items()},
    }


def scan_together(job: Job, repos: dict[str, Repo]):
    """The code rules run once over all repos; the checks run for each repo."""
    from dataclasses import replace

    from breaksec import checks

    names = list(repos)
    merged = {
        f"r{number}/{path}": text
        for number, name in enumerate(names)
        for path, text in repos[name].files.items()
    }
    # A root of its own that holds nothing: newer versions refuse to scan a folder that
    # contains their temporary folder.
    code = engine.run_semgrep(Repo(job.folder({}), merged), tests=frozenset())
    for line in code.warnings:
        if "NOT CHECKED" in line:
            job.fail("crash", "Semgrep did not finish", line)
    found = {name: [] for name in names}
    unparsed = {name: set() for name in names}
    for finding in code.findings:
        number, path = finding.path.split("/", 1)
        found[names[int(number[1:])]].append(replace(finding, path=path))
    for long in code.unparsed:
        number, path = long.split("/", 1)
        unparsed[names[int(number[1:])]].add(path)
    modules = [m.__name__ for m in engine._modules(checks)]
    for name, repo in repos.items():
        found[name] = engine._one_per_mistake(
            found[name] + engine.run_checks(repo, modules)[0], repo.files
        )
    complete = not any("NOT CHECKED" in line for line in code.warnings)
    return found, unparsed, complete


def growth_job(job: Job) -> dict:
    """How long does it take, if the input is twice as long?"""
    from breaksec.safety import script_of

    times = []
    shape = job.data
    for size in shape["sizes"]:
        body = shape["unit"] * (size // len(shape["unit"]))
        files = {**shape["files"], shape["path"]: shape["prefix"] + body + shape["suffix"]}
        repo = load(job, files)
        if shape["path"] not in repo.files:
            return {"times": [], "skipped": ["BREAK did not read the file"]}
        started = time.process_time()
        engine.scan(repo)
        breaksec.doors.find_doors(repo)
        if shape["path"].endswith((".vue", ".svelte", ".astro", ".html")):
            script_of(shape["path"], files[shape["path"]])
        times.append(time.process_time() - started)
    return {"times": times}


JOBS = {
    "scan": scan_job,
    "real": real_job,
    "cli": cli_job,
    "disguise": disguise_job,
    "growth": growth_job,
}
__all__ = ["run", "peak_memory", "SECRET"]
