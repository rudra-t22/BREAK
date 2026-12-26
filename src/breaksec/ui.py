"""What people see in a terminal: colours, a spinner and coloured diffs, drawn by Rich.

If the output goes to a file or another program, or with --plain, there are no colours and
the simple text from report.py is used instead.

Text from the scanned repo is hostile. It could try to look like our own output, for example
with a file name that holds colour codes. So every text here goes through _safe(), which
makes control characters visible, and Rich's own [bold]-style markup is switched off.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable
from contextlib import AbstractContextManager, nullcontext

from rich.console import Console
from rich.padding import Padding
from rich.rule import Rule
from rich.text import Text

from breaksec import report
from breaksec.models import Finding, Label, ScanResult
from breaksec.safety import printable, printable_name

LOGO = "█▄▄ █▀█ █▀▀ ▄▀█ █▄▀\n█▄█ █▀▄ ██▄ █▀█ █ █"
# Label: symbol, words, colour
LOOK = {
    Label.AUTO_FIX: ("●", "FIXABLE", "green"),
    Label.DETECT_ONLY: ("●", "FIX BY HAND", "red"),
    Label.MANUAL_CHECK: ("▲", "PLEASE CHECK", "yellow"),
}
TITLES = {
    "t01": "Admin page or action without a check",
    "t02": "Data opened by an id from the request",
    "t03": "Secret key where others can see it",
    "t04": "Price decided by the customer",
    "t05": "Quantity can be negative",
    "t06": "Payment that can be faked",
    "t07": "Code that can be used twice",
    "t08": "User can make themselves an admin",
    "t09": "Guessable login code",
    "t10": "Prompt injection",
    "t11": "Unsafe HTML (XSS)",
    "t12": "Unsafe file upload",
    "t13": "Secret file and Git",
    "t14": "Database open to everyone",
}


def _safe(text: str, style: str = "") -> Text:
    return Text(printable(text), style=style)


class Screen:
    def __init__(self, plain: bool = False, console: Console | None = None) -> None:
        self.console = console or Console(markup=False, highlight=False, emoji=False)
        self.fancy = self.console.is_terminal and not plain

    def busy(self, text: str) -> AbstractContextManager[object]:
        return self.console.status(text) if self.fancy else nullcontext()

    def result(self, result: ScanResult, name: str, files: int, seconds: float) -> None:
        if not self.fancy:
            print(report.as_text(result))
            return
        self._header(f"scanned {printable_name(name)} · {files} files · {seconds:.1f}s")
        for group in _groups(result.findings):
            self._group(group)
        self.footer(result)
        fixable = sum(f.label is Label.AUTO_FIX for f in result.findings)
        if fixable:
            self.console.print(
                _safe(f"Next: run fix instead of scan to see up to {fixable} fixes.", "bold")
            )

    def finding(self, finding: Finding) -> None:
        if self.fancy:
            self._group([finding])
        else:
            print("\n" + report.finding_text(finding))

    def diff(self, diff: str) -> None:
        if not self.fancy:
            print(printable(diff))
            return
        colours = {"+": "green", "-": "red", "@": "cyan"}
        for line in printable(diff).split("\n"):
            # soft_wrap: never add our own line breaks, so what you see is what is written.
            self.console.print(Text(line, style=colours.get(line[:1], "dim")), soft_wrap=True)

    def note(self, text: str) -> None:
        if self.fancy:
            self.console.print(Padding(_safe(text, "dim"), (0, 0, 0, 4)))
        else:
            print("    " + printable(text))

    def say(self, text: str) -> None:
        if self.fancy:
            self.console.print(_safe(text))
        else:
            print(printable(text))

    def footer(self, result: ScanResult) -> None:
        if not self.fancy:
            print(report.footer(result))
            return
        self.console.print(Rule(style="dim"))
        counts = Text()
        for label, (symbol, words, colour) in LOOK.items():
            number = sum(f.label is label for f in result.findings)
            if number:
                counts.append(f"{symbol} {number} {words.lower()}   ", style=f"bold {colour}")
        self.console.print(counts or _safe("Nothing found.", "bold"))
        for warning in result.warnings:
            self.console.print(_safe(f"! {printable_name(warning)}", "yellow"))
        if result.warnings:
            self.console.print(_safe("INCOMPLETE: some things were not checked.", "bold yellow"))
        self.console.print(_safe(report.DISCLAIMER, "dim"))

    def _header(self, text: str) -> None:
        can_draw = "utf" in self.console.encoding.lower()
        self.console.print()
        self.console.print(Text(LOGO if can_draw else "BREAK", style="bold magenta"))
        self.console.print(_safe(text, "dim"))
        self.console.print()

    def _group(self, findings: list[Finding]) -> None:
        first = findings[0]
        symbol, words, colour = LOOK[first.label]
        title = TITLES.get(first.rule_id.split(".")[1], first.rule_id)
        self.console.print(
            Text.assemble((f"{symbol} {words}  ", f"bold {colour}"), (title, "bold"))
        )
        for f in findings:
            place = _safe(f"{printable_name(f.path)}:{f.line}", "cyan")
            self.console.print(Padding(place, (0, 0, 0, 2)))
        self.console.print(Padding(_safe(first.message), (0, 0, 0, 2)))
        self.console.print(Padding(_safe(f"→ {first.guidance}", "dim"), (0, 0, 1, 2)))


def _groups(findings: Iterable[Finding]) -> list[list[Finding]]:
    """Put findings with the same text together, so that the advice is shown once."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.rule_id, f.message), []).append(f)
    order = list(LOOK)
    return sorted(groups.values(), key=lambda g: order.index(g[0].label))


def use_safe_encoding() -> None:
    """Windows consoles may not support every character found in a repo."""
    sys.stdout.reconfigure(errors="backslashreplace")
