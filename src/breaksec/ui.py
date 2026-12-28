"""What people see in a terminal: colours, a spinner and coloured diffs, drawn by Rich.

If the output goes to a file or another program, or with --plain, there are no colours and
the simple text from report.py is used instead.

Text from the scanned repo is hostile. It could try to look like our own output, for example
with a file name that holds colour codes. So every text here goes through _safe(), which
makes control characters visible, and Rich's own [bold]-style markup is switched off.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager

from rich.console import Console
from rich.padding import Padding
from rich.rule import Rule
from rich.text import Text

from breaksec import report
from breaksec.models import Finding, Label, ScanResult
from breaksec.safety import printable, printable_name

# Only ASCII, so that every terminal can show it.
LOGO = r"""
oooooooooo.  ooooooooo.   oooooooooooo       .o.       oooo    oooo
`888'   `Y8b `888   `Y88. `888'     `8      .888.      `888   .8P'
 888     888  888   .d88'  888             .8"888.      888  d8'
 888oooo888'  888ooo88P'   888oooo8       .8' `888.     88888[
 888    `88b  888`88b.     888    "      .88ooo8888.    888`88b.
 888    .88P  888  `88b.   888       o  .8'     `888.   888  `88b.
o888bood8P'  o888o  o888o o888ooooood8 o88o     o8888o o888o  o888o"""
MAX_PLACES = 5  # per problem in the short list
# Label: symbol, words, colour. What BREAK is sure of comes before what it asks you to check.
LOOK = {
    Label.DETECT_ONLY: ("●", "FIX BY HAND", "red"),
    Label.AUTO_FIX: ("●", "FIXABLE", "green"),
    Label.MANUAL_CHECK: ("▲", "PLEASE CHECK", "yellow"),
}


def _safe(text: str, style: str = "") -> Text:
    return Text(printable(text), style=style)


class Screen:
    def __init__(self, plain: bool = False, console: Console | None = None) -> None:
        self.console = console or Console(markup=False, highlight=False, emoji=False)
        self.fancy = self.console.is_terminal and not plain

    @contextmanager
    def busy(self, text: str) -> Iterator[Callable[[str], None]]:
        """Show that BREAK is working. Gives a function that changes the text."""
        if self.fancy:
            with self.console.status(text) as status:
                yield status.update
        else:
            yield lambda text: None

    def result(
        self, result: ScanResult, name: str, files: int, seconds: float, details: bool = False
    ) -> None:
        if not self.fancy:
            print(report.as_text(result, details))
            return
        self._header(f"scanned {printable_name(name)} · {files} files · {seconds:.1f}s")
        if details:
            for group in _groups(result.findings, lambda f: (f.rule_id, f.message)):
                self._group(group)
        else:
            for group in _groups(result.findings, lambda f: (report.title(f), f.label)):
                self._short_group(group)
        self.footer(result)
        self._next_steps(result, details)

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
        # In a narrow window the logo would wrap and be unreadable.
        fits = self.console.width >= max(map(len, LOGO.splitlines()))
        self.console.print(Text(LOGO if fits else "\nBREAK", style="bold magenta"))
        self.console.print()
        self.console.print(_safe(text, "dim"))
        self.console.print()

    def _group(self, findings: list[Finding]) -> None:
        first = findings[0]
        self._heading(first)
        self._places(findings)
        self.console.print(Padding(_safe(first.message), (0, 0, 0, 2)))
        self.console.print(Padding(_safe(f"→ {first.guidance}", "dim"), (0, 0, 1, 2)))

    def _short_group(self, findings: list[Finding]) -> None:
        self._heading(findings[0])
        self._places(findings[:MAX_PLACES])
        hidden = len(findings) - MAX_PLACES
        if hidden > 0:
            self.console.print(Padding(_safe(f"and {hidden} more", "dim"), (0, 0, 0, 2)))
        self.console.print()

    def _heading(self, finding: Finding) -> None:
        symbol, words, colour = LOOK[finding.label]
        label = (f"{symbol} {words}".ljust(16), f"bold {colour}")
        self.console.print(Text.assemble(label, (report.title(finding), "bold")))

    def _places(self, findings: list[Finding]) -> None:
        for f in findings:
            place = _safe(f"{printable_name(f.path)}:{f.line}", "cyan")
            self.console.print(Padding(place, (0, 0, 0, 2)))

    def _next_steps(self, result: ScanResult, details: bool) -> None:
        if result.findings and not details:
            self.console.print(_safe("What it means and how to fix it:  add --details", "bold"))
        fixable = sum(f.label is Label.AUTO_FIX for f in result.findings)
        if fixable:
            text = f"Let BREAK offer up to {fixable} fixes:       use fix instead of scan"
            self.console.print(_safe(text, "bold"))


def _groups(
    findings: Iterable[Finding], same: Callable[[Finding], tuple[str, str]]
) -> list[list[Finding]]:
    """Put findings of the same kind together, the certain ones first."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault(same(f), []).append(f)
    order = list(LOOK)
    return sorted(groups.values(), key=lambda g: order.index(g[0].label))


def use_safe_encoding() -> None:
    """Windows consoles may not support every character found in a repo."""
    sys.stdout.reconfigure(errors="backslashreplace")
