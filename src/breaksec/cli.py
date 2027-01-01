"""BREAK finds common security mistakes in web apps, and fixes the ones it can fix safely.

Exit codes of scan, prompt and fix: 0 = nothing was found, and BREAK noticed nothing that it could
not check; 1 = there are problems, also if you dismissed them all; 2 = BREAK failed, or found
nothing but could not check everything (see the warnings). With scan --changed: 0 = nothing new,
1 = new problems, 2 = BREAK failed, or could not check everything. 130 = stopped with Ctrl+C.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

from breaksec import __version__, local_state
from breaksec.diff import unified_diff
from breaksec.dismissals import (
    count,
    fingerprints,
    is_hidden,
    only_new,
    read_scan,
    read_state,
    remember,
    short_ids,
    visible,
)
from breaksec.doors import find_doors
from breaksec.engine import propose, scan, verify
from breaksec.models import Finding, Label, Repo, ScanResult
from breaksec.priority import most_urgent
from breaksec.prompt import as_prompt
from breaksec.report import as_json, doors_as_json
from breaksec.safety import UnsafePathError, load_repo, printable_name, write_file
from breaksec.ui import Screen, use_safe_encoding

MAX_FIXES = 100  # each one needs its own Semgrep run of a few seconds


def ask(question: str) -> bool:
    try:
        return input(question).strip().lower() in {"y", "yes"}
    except EOFError:  # nobody is there to answer, so the answer is no
        return False


def fix_repo(
    repo: Repo,
    approve: Callable[[str], bool],
    write: bool,
    screen: Screen | None = None,
    *,
    respect_dismissals: bool = False,
) -> tuple[Repo, ScanResult]:
    """Offer each verified fix. Returns the repo with the approved fixes, and its scan."""
    screen = screen or Screen(plain=True)
    with screen.busy("Scanning...") as tell:
        result = scan(repo, tell)
    state = read_state(repo) if respect_dismissals else None
    # Findings we are done with, per rule and file. We count them, because their line
    # numbers move when a fix is applied. Findings are always handled from top to bottom.
    done: Counter[tuple[str, str]] = Counter()
    shown = visible(repo, result, state) if respect_dismissals else result
    checked = 0
    while True:
        finding = _next_finding(shown, done)
        if finding is None:
            return repo, shown
        key = (finding.rule_id, finding.path)
        done[key] += 1
        screen.finding(finding)
        # The engine must verify against the complete scan, including hidden findings.
        fix = propose(repo, finding)
        if fix is None:
            screen.note("No automatic fix. Follow the advice above.")
            continue
        if fix.path not in repo.files and os.path.lexists(repo.root / fix.path):
            # The fixer thinks that there is no such file, so its text would replace yours.
            screen.note(
                f"No automatic fix: {printable_name(fix.path)} exists, but BREAK could not read "
                "it. If it is not saved as UTF-8 text, save it that way and try again."
            )
            continue
        if checked == MAX_FIXES:
            screen.note(
                f"Stopped: BREAK checks at most {MAX_FIXES} fixes at a time. There may be more. "
                "Apply these fixes or dismiss the findings, then run breaksec fix again."
            )
            return repo, shown
        checked += 1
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
        shown = visible(repo, result, state) if respect_dismissals else result
        done[key] -= 1  # it is gone from the results, so there is nothing to skip


def _next_finding(result: ScanResult, done: Counter[tuple[str, str]]) -> Finding | None:
    seen: Counter[tuple[str, str]] = Counter()
    for finding in result.findings:
        key = (finding.rule_id, finding.path)
        seen[key] += 1
        if seen[key] > done[key]:
            return finding
    return None


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        """The message can repeat an argument, such as a file name from a hostile repo."""
        super().error(printable_name(message))


def _arguments() -> argparse.ArgumentParser:
    parser = _Parser(prog="breaksec", description=__doc__)
    parser.add_argument("--version", action="version", version=f"BREAK {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_cmd = commands.add_parser("scan", help="report problems; changes nothing")
    scan_cmd.add_argument("--format", choices=["text", "json"], default="text")
    scan_cmd.add_argument(
        "--details", action="store_true", help="also explain each problem and how to fix it"
    )
    scan_cmd.add_argument(
        "--changed", action="store_true", help="only what is new since an earlier scan"
    )
    prompt_cmd = commands.add_parser(
        "prompt", help="write a text for your AI coding tool, so that it can fix the problems"
    )
    for command, what, note in (
        (scan_cmd, "list", " (in a terminal: at most 5 places each; --details shows all)"),
        (prompt_cmd, "include", ""),
    ):
        command.add_argument(
            "--all",
            action="store_true",
            help=f"{what} every problem, not only the most urgent{note}",
        )
    doors_cmd = commands.add_parser(
        "doors", help="show every page, action and table of your app, and who can open it"
    )
    doors_cmd.add_argument("--format", choices=["text", "json"], default="text")
    fix_cmd = commands.add_parser("fix", help="show each fix and ask before writing it")
    fix_cmd.add_argument("--patch-out", type=Path, help="save all fixes here; change nothing else")
    dismiss = commands.add_parser("dismiss", help="hide a false alarm by its scan ID")
    dismiss.add_argument("id")
    dismiss.add_argument(
        "--reason", default="", help="saved locally as text; omit secrets and code"
    )
    restore = commands.add_parser("restore", help="undo a dismissal")
    restore.add_argument("id")
    saved = commands.add_parser("dismissed", help="list saved IDs and reasons")
    move = commands.add_parser(
        "move-project", help="move dismissals from an old folder to a new one"
    )
    move.add_argument("repo", type=Path, metavar="old")
    move.add_argument("destination", type=Path, metavar="new")
    for command in (scan_cmd, prompt_cmd, doors_cmd, fix_cmd, dismiss, restore, saved):
        command.add_argument(
            "repo", type=Path, nargs="?", default=".", help="the folder; without it, this folder"
        )
        command.add_argument("--plain", action="store_true", help="simple text without colours")
    return parser


def _scan(repo: Repo, args: argparse.Namespace, screen: Screen, start: float) -> int:
    """Always the whole repo: a change in one file can cause a problem in another."""
    now = int(time.time())
    if args.format == "json":
        result = scan(repo)
    else:
        with screen.busy("Scanning...") as tell:
            result = scan(repo, tell)
    state = read_state(repo)
    if args.changed:
        shown = only_new(repo, result, state, read_scan(repo, result, state))
    else:
        shown = visible(repo, result, state)
    if args.format == "json":
        print(as_json(shown))
    else:
        show = "details" if args.details else "all" if args.all else "first"
        screen.result(shown, repo.root.name, len(repo.files), time.monotonic() - start, show)
    saved = remember(repo, result, state, now)
    if not saved:
        print("Could not save this scan for a later --changed.", file=sys.stderr)
    if not args.changed:
        return _exit_code(result)
    return 2 if result.warnings else 1 if shown.findings else 0


def _exit_code(result: ScanResult) -> int:
    if result.findings or count(result):  # dismissed problems are still problems
        return 1
    return 2 if result.warnings else 0


def _doors(repo: Repo, args: argparse.Namespace, screen: Screen) -> int:
    """A list to look through, not a list of mistakes. So 0 means that the list is complete."""
    if args.format == "json":
        doors, warnings = find_doors(repo)
        print(doors_as_json(doors, warnings))
    else:
        with screen.busy("Looking for the doors of your app..."):
            doors, warnings = find_doors(repo)
        screen.doors(doors, warnings, repo.root.name)
    return 2 if warnings else 0


def _prompt(repo: Repo, args: argparse.Namespace) -> ScanResult:
    """Only the prompt goes to the normal output, so that it can be copied or piped."""
    result = scan(repo)
    result = visible(repo, result, read_state(repo))
    print(f"{result.dismissed} dismissed.", file=sys.stderr)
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
    fixed, _ = fix_repo(
        repo, approve=lambda _: True, write=False, screen=screen, respect_dismissals=True
    )
    changed = [p for p in fixed.files if fixed.files[p] != repo.files.get(p)]
    patch = "".join(unified_diff(repo, p, fixed.files[p]) for p in changed)
    with open(args.patch_out, "xb") as fh:  # "x" refuses to overwrite a file
        fh.write(patch.encode())
    screen.say(f"Wrote fixes for {len(changed)} file(s) to {args.patch_out}.")
    screen.say("The patch may show secrets that are near a fix, so check before sharing it.")
    with screen.busy("Scanning...") as tell:
        result = scan(repo, tell)
    screen.footer(visible(repo, result, read_state(repo)))
    return result


def _manage(args: argparse.Namespace) -> int:
    """Restore and move work even after the old project folder is gone."""
    root = args.repo.resolve()
    if args.command == "move-project":
        target = args.destination.resolve(strict=True)
        if not target.is_dir():
            raise ValueError("Expected a folder")
        state = local_state.load(root, target)
        new = local_state.project_id(state.key, target)
        if state.projects.get(new):
            print("The destination already has dismissals.")
            return 2
        scan_moved = new != state.project and local_state.move_scans(state, root, target)
        if not state.records and not scan_moved:
            print("Nothing was saved for that folder.")
            return 2
        state.projects[new] = state.projects.pop(state.project)
        state.save(root, target)
        print(f"Moved {len(state.projects[new])} dismissal(s).")
        return 0

    state = local_state.load(root)
    records = state.records
    ids = short_ids(list(records))
    if args.command == "dismissed":
        locations = {}
        if records and root.is_dir():
            repo = load_repo(root)
            result = scan(repo)
            for warning in result.warnings:
                print(f"warning: {printable_name(warning)}", file=sys.stderr)
            codes = fingerprints(repo, result.findings, state.key)
            for f, code in zip(result.findings, codes, strict=True):
                locations[code] = f"{printable_name(f.path)}:{f.line}  {f.rule_id}"
        for code, record in records.items():
            reason = local_state.reason_of(record)
            place = locations.get(code, "(no current match)")
            print(f"[{ids[code]}] {place}  {printable_name(reason) or '(no reason)'}")
        print(f"{len(records)} dismissed (saved, including earlier findings).")
        return 0
    if args.command == "restore":
        matches = [code for code, short in ids.items() if short == args.id]
        if len(matches) != 1:
            print("No unique saved ID. Run breaksec dismissed to see the list.")
            return 2
        del records[matches[0]]
        state.save(root)
        print(f"Restored {args.id}. {len(records)} dismissed.")
        return 0

    repo = load_repo(root)
    result = scan(repo)
    codes = fingerprints(repo, result.findings, state.key)
    ids = short_ids([*codes, *records])
    for warning in result.warnings:
        print(f"warning: {printable_name(warning)}", file=sys.stderr)
    matches = [
        (f, code)
        for f, code in zip(result.findings, codes, strict=True)
        if code and ids[code] == args.id and not is_hidden(f, code, state)
    ]
    if len(matches) != 1:
        print("No unique current finding with that ID. Run breaksec scan again.")
        return 2
    reason = printable_name(args.reason.strip())
    if len(reason) > 240:
        print("Use at most 240 characters for the reason.")
        return 2
    [(finding, code)] = matches
    records[code] = {"question": reason} if finding.label is Label.MANUAL_CHECK else reason
    state.save(root)
    print(f"Dismissed {args.id}. {len(records)} dismissed. Undo with breaksec restore {args.id}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _arguments().parse_args(argv)
    use_safe_encoding()
    try:
        code = _run(args)
        sys.stdout.flush()  # here, so that an error still gets our message and exit code
        return code
    except KeyboardInterrupt:  # Ctrl+C
        print("breaksec: stopped.", file=sys.stderr)
        return 130  # what programs use for "stopped by the user"
    except OSError as error:
        print(f"breaksec: {printable_name(str(error))}", file=sys.stderr)
        _drop_output_that_cannot_be_written()
        return 2
    except Exception as error:  # Python would exit with 1, which means "findings left"
        print(f"breaksec: internal error ({type(error).__name__})", file=sys.stderr)
        return 2


def _drop_output_that_cannot_be_written() -> None:
    """If the reader has gone, as with `| head`, Python would fail again when it ends."""
    try:
        sys.stdout.flush()
    except OSError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _run(args: argparse.Namespace) -> int:
    # restore and dismissed also work after the folder is gone. These two can't.
    needed = {"dismiss": "repo", "move-project": "destination"}.get(args.command)
    if needed and not (folder := getattr(args, needed)).is_dir():
        print(f"breaksec: not a folder: {printable_name(str(folder))}", file=sys.stderr)
        return 2
    if args.command in {"dismiss", "dismissed", "restore", "move-project"}:
        try:
            return _manage(args)
        except (OSError, ValueError, RecursionError):
            print(
                "Could not read or save dismissals. Check the project and local data folder.",
                file=sys.stderr,
            )
            return 2
    if args.command == "fix" and (patch := args.patch_out):
        # Say it now, not after all the scans. _save_patch still refuses to overwrite.
        if os.path.lexists(patch) or not patch.parent.is_dir():
            why = "it exists already" if os.path.lexists(patch) else "there is no such folder"
            print(f"breaksec: can't save {printable_name(str(patch))}: {why}", file=sys.stderr)
            return 2
    screen = Screen(args.plain)
    start = time.monotonic()
    repo = load_repo(args.repo)
    if args.command == "scan":
        return _scan(repo, args, screen, start)
    if args.command == "doors":
        return _doors(repo, args, screen)
    if args.command == "prompt":
        result = _prompt(repo, args)
    elif args.patch_out:
        result = _save_patch(repo, args, screen)
    else:
        _, result = fix_repo(repo, approve=ask, write=True, screen=screen, respect_dismissals=True)
        screen.footer(result)
        screen.say("Now run your own tests.")
    return _exit_code(result)
