"""The command line: `breaksec scan <repo>` and `breaksec fix <repo>`.

Exit codes: 0 = everything was checked and nothing found, 1 = findings left,
2 = BREAK failed, or found nothing but could not check everything (see the warnings).
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from breaksec.diff import unified_diff
from breaksec.engine import propose, scan, verify
from breaksec.models import Finding, Repo, ScanResult
from breaksec.report import as_json, as_text, finding_text, footer
from breaksec.safety import UnsafePathError, load_repo, printable, printable_name, write_file


def ask(question: str) -> bool:
    try:
        return input(question).strip().lower() in {"y", "yes"}
    except EOFError:  # nobody is there to answer, so the answer is no
        return False


def fix_repo(repo: Repo, approve: Callable[[str], bool], write: bool) -> tuple[Repo, ScanResult]:
    """Offer each verified fix. Returns the repo with the approved fixes, and its scan."""
    result = scan(repo)
    # Findings we are done with, per rule and file. We count them, because their line
    # numbers move when a fix is applied. Findings are always handled from top to bottom.
    done: Counter[tuple[str, str]] = Counter()
    while True:
        finding = _next_finding(result, done)
        if finding is None:
            return repo, result
        key = (finding.rule_id, finding.path)
        done[key] += 1
        print("\n" + finding_text(finding))
        fix = propose(repo, finding)
        if fix is None:
            print("    No automatic fix. Follow the advice above.")
            continue
        after, problem = verify(repo, result, finding, fix)
        if problem:
            print(f"    Fix not verified, so not offered: {problem}.")
            continue
        if write:
            print(printable(unified_diff(repo, fix.path, fix.new_text)))
        if not approve(f"{fix.summary} Apply to {printable_name(fix.path)}? [y/N] "):
            continue
        if write:
            try:
                write_file(repo, fix.path, fix.new_text)
            except (UnsafePathError, OSError) as error:
                print(f"    Not written: {printable_name(str(error))}")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="breaksec", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan_cmd = commands.add_parser("scan", help="report problems; changes nothing")
    scan_cmd.add_argument("repo", type=Path)
    scan_cmd.add_argument("--format", choices=["text", "json"], default="text")
    fix_cmd = commands.add_parser("fix", help="show each fix and ask before writing it")
    fix_cmd.add_argument("repo", type=Path)
    fix_cmd.add_argument("--patch-out", type=Path, help="save all fixes here; change nothing else")
    args = parser.parse_args(argv)
    # Windows consoles may not support every character found in a repo.
    sys.stdout.reconfigure(errors="backslashreplace")
    try:
        original = load_repo(args.repo)
        if args.command == "scan":
            result = scan(original)
            print(as_json(result) if args.format == "json" else as_text(result))
        elif args.patch_out:
            fixed, _ = fix_repo(original, approve=lambda _: True, write=False)
            changed = [p for p in fixed.files if fixed.files[p] != original.files.get(p)]
            patch = "".join(unified_diff(original, p, fixed.files[p]) for p in changed)
            with open(args.patch_out, "xb") as fh:  # "x" refuses to overwrite a file
                fh.write(patch.encode())
            print(f"Wrote fixes for {len(changed)} file(s) to {args.patch_out}.")
            print("The patch may show secrets that are near a fix, so check before sharing it.")
            result = scan(original)
            print(footer(result))
        else:
            _, result = fix_repo(original, approve=ask, write=True)
            print("\n" + footer(result) + "\nNow run your own tests.")
    except OSError as error:
        print(f"breaksec: {printable(str(error))}", file=sys.stderr)
        return 2
    except Exception as error:  # Python would exit with 1, which means "findings left"
        print(f"breaksec: internal error ({type(error).__name__})", file=sys.stderr)
        return 2
    if result.findings:
        return 1
    return 2 if result.warnings else 0
