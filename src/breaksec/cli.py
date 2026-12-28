"""The command line: `breaksec scan`, `breaksec prompt` and `breaksec fix`.

Exit codes: 0 = everything was checked and nothing found, 1 = findings left,
2 = BREAK failed, or found nothing but could not check everything (see the warnings).
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from breaksec.diff import unified_diff
from breaksec.engine import propose, scan, verify
from breaksec.models import Finding, Repo, ScanResult
from breaksec.priority import most_urgent
from breaksec.prompt import as_prompt
from breaksec.report import as_json
from breaksec.safety import UnsafePathError, load_repo, printable, printable_name, write_file
from breaksec.ui import Screen, use_safe_encoding


def ask(question: str) -> bool:
    try:
        return input(question).strip().lower() in {"y", "yes"}
    except EOFError:  # nobody is there to answer, so the answer is no
        return False


def fix_repo(
    repo: Repo, approve: Callable[[str], bool], write: bool, screen: Screen | None = None
) -> tuple[Repo, ScanResult]:
    """Offer each verified fix. Returns the repo with the approved fixes, and its scan."""
    screen = screen or Screen(plain=True)
    with screen.busy("Scanning...") as tell:
        result = scan(repo, tell)
    # Findings we are done with, per rule and file. We count them, because their line
    # numbers move when a fix is applied. Findings are always handled from top to bottom.
    done: Counter[tuple[str, str]] = Counter()
    while True:
        finding = _next_finding(result, done)
        if finding is None:
            return repo, result
        key = (finding.rule_id, finding.path)
        done[key] += 1
        screen.finding(finding)
        fix = propose(repo, finding)
        if fix is None:
            screen.note("No automatic fix. Follow the advice above.")
            continue
        with screen.busy("Checking the fix..."):
            after, problem = verify(repo, result, finding, fix)
        if problem:
            screen.note(f"Fix not verified, so not offered: {problem}.")
            continue
        if write:
            screen.diff(unified_diff(repo, fix.path, fix.new_text))
        if not approve(f"{fix.summary} Apply to {printable_name(fix.path)}? [y/N] "):
            continue
        if write:
            try:
                write_file(repo, fix.path, fix.new_text)
            except (UnsafePathError, OSError) as error:
                screen.note(f"Not written: {printable_name(str(error))}")
                continue
        repo, result = repo.with_file(fix.path, fix.new_text), after
        done[key] -= 1  # it is gone from the results, so there is nothing to skip


def _next_finding(result: ScanResult, done: Counter[tuple[str, str]]) -> Finding | None:
    seen: Counter[tuple[str, str]] = Counter()
    for finding in result.findings:
        key = (finding.rule_id, finding.path)
        seen[key] += 1
        if seen[key] > done[key]:
            return finding
    return None


def _arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="breaksec", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan_cmd = commands.add_parser("scan", help="report problems; changes nothing")
    scan_cmd.add_argument("--format", choices=["text", "json"], default="text")
    scan_cmd.add_argument(
        "--details", action="store_true", help="also explain each problem and how to fix it"
    )
    prompt_cmd = commands.add_parser(
        "prompt", help="write a text for your AI coding tool, so that it can fix the problems"
    )
    for command, what in ((scan_cmd, "list"), (prompt_cmd, "include")):
        command.add_argument(
            "--all", action="store_true", help=f"{what} every problem, not only the most urgent"
        )
    fix_cmd = commands.add_parser("fix", help="show each fix and ask before writing it")
    fix_cmd.add_argument("--patch-out", type=Path, help="save all fixes here; change nothing else")
    for command in (scan_cmd, prompt_cmd, fix_cmd):
        command.add_argument(
            "repo", type=Path, nargs="?", default=".", help="the folder; without it, this folder"
        )
        command.add_argument("--plain", action="store_true", help="simple text without colours")
    return parser


def _scan(repo: Repo, args: argparse.Namespace, screen: Screen, start: float) -> ScanResult:
    if args.format == "json":
        result = scan(repo)
        print(as_json(result))
        return result
    with screen.busy("Scanning...") as tell:
        result = scan(repo, tell)
    show = "details" if args.details else "all" if args.all else "first"
    screen.result(result, repo.root.name, len(repo.files), time.monotonic() - start, show)
    return result


def _prompt(repo: Repo, args: argparse.Namespace) -> ScanResult:
    """Only the prompt goes to the normal output, so that it can be copied or piped."""
    result = scan(repo)
    chosen = result.findings
    if not args.all:
        chosen = [finding for group in most_urgent(chosen) for finding in group]
    print(as_prompt(chosen))
    for warning in result.warnings:
        print(f"warning: {printable_name(warning)}", file=sys.stderr)
    if left := len(result.findings) - len(chosen):
        print(f"({left} less urgent problems are left out. Add --all for them.)", file=sys.stderr)
    return result


def _save_patch(repo: Repo, args: argparse.Namespace, screen: Screen) -> ScanResult:
    fixed, _ = fix_repo(repo, approve=lambda _: True, write=False, screen=screen)
    changed = [p for p in fixed.files if fixed.files[p] != repo.files.get(p)]
    patch = "".join(unified_diff(repo, p, fixed.files[p]) for p in changed)
    with open(args.patch_out, "xb") as fh:  # "x" refuses to overwrite a file
        fh.write(patch.encode())
    screen.say(f"Wrote fixes for {len(changed)} file(s) to {args.patch_out}.")
    screen.say("The patch may show secrets that are near a fix, so check before sharing it.")
    with screen.busy("Scanning...") as tell:
        result = scan(repo, tell)
    screen.footer(result)
    return result


def main(argv: list[str] | None = None) -> int:
    args = _arguments().parse_args(argv)
    use_safe_encoding()
    screen = Screen(args.plain)
    start = time.monotonic()
    try:
        repo = load_repo(args.repo)
        if args.command == "scan":
            result = _scan(repo, args, screen, start)
        elif args.command == "prompt":
            result = _prompt(repo, args)
        elif args.patch_out:
            result = _save_patch(repo, args, screen)
        else:
            _, result = fix_repo(repo, approve=ask, write=True, screen=screen)
            screen.footer(result)
            screen.say("Now run your own tests.")
    except OSError as error:
        print(f"breaksec: {printable(str(error))}", file=sys.stderr)
        return 2
    except Exception as error:  # Python would exit with 1, which means "findings left"
        print(f"breaksec: internal error ({type(error).__name__})", file=sys.stderr)
        return 2
    if result.findings:
        return 1
    return 2 if result.warnings else 0
