"""Run Semgrep with BREAK's own rules and turn its JSON into Findings.

Semgrep never sees the scanned repo. It gets a temporary folder of copies with
neutral names (f000000.tsx). So the repo's ignore files, odd file names and
links cannot hide code from Semgrep or attack it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import sysconfig
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Any

from breaksec.app_code import test_files
from breaksec.models import Finding, Label, Repo, ScanResult
from breaksec.safety import (
    CODE_SUFFIXES,
    PAGE_SUFFIXES,
    PYTHON_SUFFIXES,
    run_program,
    script_of,
)

BLOCKED_BY_WINDOWS = 0xC0E90002  # what a program returns if Windows refuses to load it
START_BLOCKED_BY_WINDOWS = 4551  # the error if it may not even start
BLOCKED = (
    "Windows Smart App Control blocked a part of Semgrep, because it isn't signed and Windows "
    "doesn't know it. Nothing is wrong with your project. Try once more: it can take Windows a "
    "moment to recognise a new program"
)
RULES_DIR = Path(__file__).parent / "rules"
SCAN_TIMEOUT_SECONDS = 300  # for one part of the repo
TOTAL_TIMEOUT_SECONDS = 1_800  # for all parts together
PART_BYTES = 4_000_000
SMALL_REPO_BYTES = 500_000  # not worth splitting: every start of Semgrep takes seconds
# Semgrep gives up on a file if one rule needs longer than this. Large files need more time.
RULE_SECONDS, LARGE_FILE_RULE_SECONDS = 10, 60
LARGE_FILE_BYTES = 100_000
MAX_NESTING = 1_000


class SemgrepError(RuntimeError):
    """Semgrep did not finish, so its results cannot be trusted."""


class SemgrepUnusable(SemgrepError):
    """Semgrep can't run at all here, so trying the other parts makes no sense."""


def _semgrep_path() -> str:
    """Use the Semgrep installed next to this Python: the version we pinned."""
    exe = "semgrep.exe" if sys.platform == "win32" else "semgrep"
    # Next to Python in a virtual environment. Otherwise, Windows has a folder called Scripts.
    folders = (Path(sys.executable).parent, Path(sysconfig.get_path("scripts")))
    for folder in folders:
        if (folder / exe).is_file():
            return str(folder / exe)
    raise SemgrepUnusable(f"Semgrep not found in {folders[0]}. Install BREAK again.")


# Two rule files take most of the time, so in a large repo they see only the files in which they
# can find something. The words below cover everything that those rules look for; a test
# checks that the findings stay the same. Change the words if you change the rules.
#
# Prices and quantities: a request (or a browser that saves data), and also some amount.
_REQUEST = re.compile(
    r"(?i)\bjson\s*\(|formData|\bbody\b|\bquery\b|searchParams|use server|\bpayload\b"
    r"|createServerFn"
)
_SAVES = re.compile(r"\.\s*(?:insert|update|upsert|create|createMany|set|values)\s*\(")
_AMOUNT = re.compile(
    r"(?i)price|cost|amount|cents|fee|total|discount|currency|(?:hour|dai|night|week|month)ly_?rate"
    r"|rate_?per|per_?(?:night|day|hour|seat|ticket|unit|item|person)|stock|inventory|balance"
    r"|credits|points|seats|spots|available|remaining|quantity|qty|tickets|guests|nights|units"
    r"|attendees|count|days|people"
)


def may_have_amounts(text: str) -> bool:
    asks = _REQUEST.search(text) or ("use client" in text and _SAVES.search(text))
    return bool(asks and _AMOUNT.search(text))


# AI: a prompt, a model's answer or a tool.
_AI = re.compile(
    r"(?i:system|developer|instructions|\bmodel\b|choices|output_text|generateContent"
    r"|(?:generate|stream)(?:Text|Object)|use(?:Chat|Completion|Object)|\btool\s*\(|openai"
    r"|anthropic|openrouter|groq|googleapis|mistral)"
    r"|(?:ask|call|query|run|prompt|get|fetch|generate)\w*?"
    r"(?:AI|Ai|LLM|Llm|GPT|Gpt|Claude|Gemini|Anthropic|Model)"
)


def may_have_ai(text: str) -> bool:
    return bool(_AI.search(text))


SLOW_RULES = {
    "t04-t05-request-values.yaml": may_have_amounts,
    "t10-prompt-injection.yaml": may_have_ai,
}


@dataclass(frozen=True)
class Part:
    """What one run of Semgrep does."""

    rules: list[Path]
    paths: list[str]
    rule_seconds: int = RULE_SECONDS


def _parts(repo: Repo, code: list[str]) -> list[Part]:
    """Split the work, so that one slow file can't cost us the results of all others."""
    size = {path: len(repo.files[path]) for path in code}
    large = [path for path in code if size[path] > LARGE_FILE_BYTES]
    rules = sorted(RULES_DIR.rglob("*.yaml"))
    if sum(size.values()) <= SMALL_REPO_BYTES:
        return [Part(rules, code, LARGE_FILE_RULE_SECONDS if large else RULE_SECONDS)]
    work = [([rule for rule in rules if rule.name not in SLOW_RULES], code)]
    for rule in rules:
        if may_find_something := SLOW_RULES.get(rule.name):
            work.append(([rule], [p for p in code if may_find_something(repo.files[p])]))
    parts = []
    for some_rules, paths in work:
        batch: list[str] = []
        total = 0
        for path in paths:
            if size[path] > LARGE_FILE_BYTES:
                parts.append(Part(some_rules, [path], LARGE_FILE_RULE_SECONDS))
                continue
            batch.append(path)
            total += size[path]
            if total > PART_BYTES:
                parts.append(Part(some_rules, batch))
                batch, total = [], 0
        if batch:
            parts.append(Part(some_rules, batch))
    return parts


def _is_page(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in PAGE_SUFFIXES


def run_semgrep(
    repo: Repo,
    tell: Callable[[str], None] = lambda text: None,
    tests: frozenset[str] | None = None,
) -> ScanResult:
    """Run all code rules. `tell` gets a short progress text. `tests` are the files to leave out."""
    tests = test_files(repo) if tests is None else tests
    # The rules see only the scripts of .vue pages and the like, as TypeScript.
    pages = {p: script_of(p, t) for p, t in repo.files.items() if _is_page(p)}
    pages = {p: t for p, t in pages.items() if t.strip()}
    repo = replace(repo, files={**repo.files, **pages})
    suffixes = CODE_SUFFIXES | PYTHON_SUFFIXES
    code = [p for p in repo.files if p in pages or PurePosixPath(p).suffix.lower() in suffixes]
    # Tests never reach visitors, and a .d.ts file describes types and holds no code that runs.
    code = [p for p in code if not (p in tests or p.lower().endswith(".d.ts"))]
    # Thousands of brackets inside each other would keep Semgrep busy until the time limit.
    unparsed = frozenset(p for p in code if _is_too_deep(repo.files[p]))
    code = [p for p in code if p not in unparsed]
    if not code:
        return ScanResult([], parse_warnings(unparsed), unparsed)
    findings: list[Finding] = []
    problems: list[str] = []
    parts = _parts(repo, code)
    failed = 0
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    for number, part in enumerate(parts, 1):
        if len(parts) > 1:
            tell(f"Scanning... part {number} of {len(parts)}")
        try:
            result = _run_part(repo, part, deadline)
        except SemgrepError as error:
            failed += 1
            if failed == len(parts) or isinstance(error, SemgrepUnusable):
                raise
            problems.append(
                f"NOT CHECKED: the code rules did not finish for {len(part.paths)} file(s), "
                f"such as {part.paths[0]}: {error}"
            )
            continue
        findings += result.findings
        unparsed |= result.unparsed
        extra = set(result.warnings) - set(parse_warnings(result.unparsed)) - set(problems)
        problems += sorted(extra)
    warnings = [*parse_warnings(unparsed), *problems]
    return ScanResult(findings, warnings, unparsed, tuple(findings))


def _run_part(repo: Repo, part: Part, deadline: float) -> ScanResult:
    with tempfile.TemporaryDirectory(prefix="breaksec-") as tmp:
        work = Path(tmp)
        src = work / "src"
        src.mkdir()
        # An empty ignore file replaces Semgrep's defaults, which skip tests/ and more.
        (src / ".semgrepignore").touch()
        real_path = {}
        for i, path in enumerate(part.paths):
            name = f"f{i:06}{'.ts' if _is_page(path) else PurePosixPath(path).suffix.lower()}"
            (src / name).write_bytes(repo.files[path].encode())
            real_path[name] = path
        return parse_output(_run(work, part, deadline), repo, real_path)


def _is_too_deep(text: str) -> bool:
    depth = 0
    for bracket in re.finditer(r"[(\[{]|[)\]}]", text):
        depth += 1 if bracket[0] in "([{" else -1
        if depth > MAX_NESTING:
            return True
    return False


def _environment(semgrep: str, work: Path) -> dict[str, str]:
    """Semgrep starts its helper `pysemgrep` by name, so PATH decides which one runs. A fake one,
    for example in the scanned project's own .venv, could answer "nothing found". So PATH only
    has the folder of our Semgrep and the system's own programs."""
    if sys.platform == "win32":
        system = [str(Path(os.environ["SYSTEMROOT"]) / "System32")]
    else:
        system = ["/usr/bin", "/bin"]
    # PYTHONPATH and similar settings could make Semgrep load other code too.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SEMGREP_", "PYTHON"))}
    return env | {
        "PATH": os.pathsep.join([str(Path(semgrep).parent), *system]),
        "SEMGREP_SETTINGS_FILE": str(work / "settings.yml"),
        "PYTHONUTF8": "1",
    }


def _run(work: Path, part: Part, deadline: float) -> dict[str, Any]:
    semgrep = _semgrep_path()
    cmd = [semgrep, "scan", "--json", "--quiet", f"--timeout={part.rule_seconds}"]
    for rules in part.rules:
        cmd += ["--config", str(rules)]
    cmd += ["--metrics=off", "--disable-version-check"]  # no network use
    cmd += ["--disable-nosem"]  # a comment in the repo must not hide a finding
    cmd += ["--no-git-ignore", "--no-rewrite-rule-ids", "--max-target-bytes=0"]
    cmd += ["--max-memory=2000", "src"]  # megabytes
    seconds = min(SCAN_TIMEOUT_SECONDS, max(deadline - time.monotonic(), 0))
    if not seconds:
        raise SemgrepError(f"no time left after {TOTAL_TIMEOUT_SECONDS} seconds in total")
    try:
        status, out, err = run_program(cmd, work, seconds, _environment(semgrep, work))
    except subprocess.TimeoutExpired:
        raise SemgrepError(f"stopped after {seconds:.0f} seconds") from None
    except OSError as error:
        if getattr(error, "winerror", None) == START_BLOCKED_BY_WINDOWS:
            raise SemgrepUnusable(BLOCKED) from None
        raise SemgrepUnusable(f"Semgrep could not start ({error}). Install BREAK again.") from None
    if status & 0xFFFFFFFF == BLOCKED_BY_WINDOWS:
        raise SemgrepUnusable(BLOCKED)
    if status != 0:
        details = (err or out).decode("utf-8", "replace")[-2000:]
        raise SemgrepError(f"Semgrep exited with status {status}: {details}")
    try:
        return json.loads(out)
    except ValueError:
        raise SemgrepError("Semgrep's answer could not be read") from None


def parse_output(data: dict[str, Any], repo: Repo, real_path: dict[str, str]) -> ScanResult:
    def original(path: str) -> str:
        return real_path[Path(path).name]

    findings = []
    for r in data["results"]:
        path, meta = original(r["path"]), r["extra"]["metadata"]
        raw = repo.files[path].encode()
        findings.append(
            Finding(
                rule_id=r["check_id"],
                path=path,
                line=r["start"]["line"],
                message=r["extra"]["message"].strip(),
                guidance=meta["guidance"].strip(),
                label=Label(meta["label"]),
                cwe=meta["cwe"],
                owasp=meta["owasp"],
                # Semgrep counts bytes; Python strings count characters.
                start=len(raw[: r["start"]["offset"]].decode()),
                end=len(raw[: r["end"]["offset"]].decode()),
            )
        )
    unparsed = frozenset(original(e["path"]) for e in data["errors"] if e.get("path"))
    warnings = parse_warnings(unparsed)
    if any(not e.get("path") for e in data["errors"]):
        warnings.append("Semgrep reported a problem without saying in which file")
    return ScanResult(findings, warnings, unparsed, tuple(findings))


def parse_warnings(unparsed: frozenset[str]) -> list[str]:
    return [f"not fully analysed (syntax error or limit): {p}" for p in sorted(unparsed)]
