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
import tempfile
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any

from breaksec.models import Finding, Label, Repo, ScanResult
from breaksec.safety import CODE_SUFFIXES, run_program

BLOCKED_BY_WINDOWS = 0xC0E90002  # what a program returns if Windows refuses to load it
RULES_DIR = Path(__file__).parent / "rules"
SCAN_TIMEOUT_SECONDS = 300
MAX_NESTING = 1_000


class SemgrepError(RuntimeError):
    """Semgrep did not finish, so its results cannot be trusted."""


def _semgrep_path() -> str:
    """Use the Semgrep installed next to this Python: the version we pinned."""
    exe = "semgrep.exe" if sys.platform == "win32" else "semgrep"
    path = Path(sys.executable).parent / exe
    if not path.is_file():
        raise SemgrepError(f"Semgrep not found at {path}. Install requirements.txt.")
    return str(path)


def run_semgrep(repo: Repo) -> ScanResult:
    code = [p for p in repo.files if PurePosixPath(p).suffix.lower() in CODE_SUFFIXES]
    # Thousands of brackets inside each other would keep Semgrep busy until the time limit.
    too_deep = frozenset(p for p in code if _is_too_deep(repo.files[p]))
    code = [p for p in code if p not in too_deep]
    if not code:
        return ScanResult([], parse_warnings(too_deep), too_deep)
    with tempfile.TemporaryDirectory(prefix="breaksec-") as tmp:
        work = Path(tmp)
        src = work / "src"
        src.mkdir()
        # An empty ignore file replaces Semgrep's defaults, which skip tests/ and more.
        (src / ".semgrepignore").touch()
        real_path = {}
        for i, path in enumerate(code):
            name = f"f{i:06}{PurePosixPath(path).suffix.lower()}"
            (src / name).write_bytes(repo.files[path].encode())
            real_path[name] = path
        data = _run(work)
    result = parse_output(data, repo, real_path)
    unparsed = result.unparsed | too_deep
    extra = [w for w in result.warnings if w not in parse_warnings(result.unparsed)]
    return replace(result, unparsed=unparsed, warnings=[*parse_warnings(unparsed), *extra])


def _is_too_deep(text: str) -> bool:
    depth = 0
    for bracket in re.finditer(r"[(\[{]|[)\]}]", text):
        depth += 1 if bracket[0] in "([{" else -1
        if depth > MAX_NESTING:
            return True
    return False


def _run(work: Path) -> dict[str, Any]:
    cmd = [_semgrep_path(), "scan", "--config", str(RULES_DIR), "--json", "--quiet"]
    cmd += ["--metrics=off", "--disable-version-check"]  # no network use
    cmd += ["--disable-nosem"]  # a comment in the repo must not hide a finding
    cmd += ["--no-git-ignore", "--no-rewrite-rule-ids", "--max-target-bytes=0"]
    cmd += ["--max-memory=2000", "src"]  # megabytes
    env = {k: v for k, v in os.environ.items() if not k.startswith("SEMGREP_")}
    env |= {"SEMGREP_SETTINGS_FILE": str(work / "settings.yml"), "PYTHONUTF8": "1"}
    try:
        status, out, err = run_program(cmd, work, SCAN_TIMEOUT_SECONDS, env)
    except subprocess.TimeoutExpired:
        raise SemgrepError(f"stopped after {SCAN_TIMEOUT_SECONDS} seconds") from None
    if status & 0xFFFFFFFF == BLOCKED_BY_WINDOWS:
        raise SemgrepError(
            "Windows Smart App Control blocked a part of Semgrep, because it isn't signed and "
            "Windows doesn't know it. Nothing is wrong with your project"
        )
    if status != 0:
        details = (err or out).decode("utf-8", "replace")[-2000:]
        raise SemgrepError(f"Semgrep exited with status {status}: {details}")
    return json.loads(out)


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
