"""Command-line entry point.

    guard scan PATH [--format text|json]
    guard fix  PATH [--dry-run] [--test-cmd "pytest -q"] [--no-tests]

Exit codes (so CI can act on them):
    0  nothing left to do
    1  findings remain (scan found some, or fix couldn't fix them all)
    2  guard itself couldn't run (semgrep missing, tests already failing, ...)
"""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

from guard import __version__, report
from guard.detect.semgrep import SemgrepDetector, SemgrepError
from guard.engine import BaselineTestsFailing, Status, fix_repo


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="guard", description="Find and fix security faults common in AI-generated code."
    )
    p.add_argument("--version", action="version", version=f"guard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="report findings, change nothing")
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", choices=["text", "json"], default="text")

    fix = sub.add_parser("fix", help="apply verified fixes to the working tree")
    fix.add_argument("path", type=Path)
    fix.add_argument("--format", choices=["text", "json"], default="text")
    fix.add_argument("--dry-run", action="store_true", help="show patches, write nothing")
    fix.add_argument(
        "--test-cmd",
        default=f"{sys.executable} -m pytest -q -x -p no:cacheprovider",
        help="command that runs the repo's tests (default: pytest)",
    )
    fix.add_argument("--no-tests", action="store_true", help="verify by re-scan only")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    # A diff can contain any character; don't crash on consoles that can't show some.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    if not args.path.exists():
        print(f"guard: {args.path} does not exist", file=sys.stderr)
        return 2
    detector = SemgrepDetector()

    try:
        if args.command == "scan":
            result = detector.scan([args.path])
            fmt = report.scan_json if args.format == "json" else report.scan_text
            print(fmt(result))
            return 1 if result.findings else 0

        # Windows paths contain backslashes, which POSIX-style splitting would eat.
        posix = sys.platform != "win32"
        test_cmd = None if args.no_tests else shlex.split(args.test_cmd, posix=posix)
        outcomes, baseline = fix_repo(args.path, detector, test_cmd, dry_run=args.dry_run)
    except SemgrepError as e:
        print(f"guard: {e}", file=sys.stderr)
        return 2
    except BaselineTestsFailing as e:
        print(
            "guard: the tests already fail before any fix, so they can't verify fixes.\n"
            "Fix the tests first, or pass --no-tests to verify by re-scan only.\n\n" + str(e),
            file=sys.stderr,
        )
        return 2

    if baseline is not None and not baseline.ran:
        print(
            "warning: no tests were found; fixes were verified by re-scan only.\n", file=sys.stderr
        )
    print(report.fix_json(outcomes) if args.format == "json" else report.fix_text(outcomes))
    return 0 if all(o.status is Status.FIXED for o in outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
