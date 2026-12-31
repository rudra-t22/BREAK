"""What people see in a terminal: colours, a spinner and coloured diffs, drawn by Rich.

If the output goes to a file or another program, or with --plain, there are no colours and
the simple text from report.py is used instead.

Text from the scanned repo is hostile. It could try to look like our own output, for example
with a file name that holds colour codes. So every text here goes through _safe(), which
makes control characters visible, and Rich's own [bold]-style markup is switched off.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager

from rich.cells import cell_len, chop_cells
from rich.console import Console
from rich.padding import Padding
from rich.rule import Rule
from rich.text import Text

from breaksec import priority, report
from breaksec.dismissals import View, badge, comparison, count
from breaksec.doors import Does, Door, Opens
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
MAX_PLACES = 5  # per problem in the list of --all
MAX_FIRST_PLACES = 2  # per problem on the first screen
# Label: symbol, words, colour. What BREAK is sure of comes before what it asks you to check.
LOOK = {
    Label.DETECT_ONLY: ("●", "FIX BY HAND", "red"),
    Label.AUTO_FIX: ("●", "FIXABLE", "green"),
    Label.MANUAL_CHECK: ("▲", "PLEASE CHECK", "yellow"),
}


# A part of a long diff line that starts with one of these could look like a line of its own.
_LOOKS_LIKE_A_LINE = re.compile(r"[-+@\\\s]")


def diff_rows(line: str, width: int) -> list[str]:
    """Cut a long diff line into rows. Each row after the first starts with "|".

    The terminal would break it without a sign, and then spaces in the line could put a second
    "+ ..." at the start of a row. A real diff line never starts with "|".
    """
    if cell_len(line.expandtabs()) <= width or not _LOOKS_LIKE_A_LINE.search(line[1:]):
        return [line]
    first, *others = chop_cells(line.expandtabs(), max(width - 2, 10))
    return [first, *(f"| {part}" for part in others)]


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
        self, result: ScanResult, name: str, files: int, seconds: float, show: str = "first"
    ) -> None:
        if not self.fancy:
            print(report.as_text(result, details=show == "details"))
            return
        self._header(f"scanned {printable_name(name)} · {files} files · {seconds:.1f}s")
        if show == "details":
            for group in _groups(result.findings, lambda f: (f.rule_id, f.message, f.label)):
                self._group(group)
        elif show == "all":
            for group in _groups(
                result.findings, lambda f: (report.title(f), f.label, priority.attack(f))
            ):
                self._short_group(group)
        else:
            self._first(result)
        self.footer(result, counts=show != "first")
        self._next_steps(result, show)

    def _first(self, result: ScanResult) -> None:
        """The answer to "can I ship this?", and what to do first."""
        sure = any(f.label is not Label.MANUAL_CHECK for f in result.findings)
        colour = "red" if sure else "yellow" if result.findings or result.warnings else "green"
        verdict = priority.verdict(result)
        if count(result) and not result.findings and not result.warnings:
            verdict = "All findings are dismissed. Run breaksec dismissed to review them."
            colour = "yellow"
        if isinstance(result, View) and result.since:
            if result.findings:
                verdict = f"{len(result.findings)} new since your last scan. {verdict}"
            elif result.older and not result.warnings:
                verdict = f"Nothing new, but {result.older} older problem(s) are still there."
                colour = "yellow"
        self.console.print(_safe(verdict, f"bold {colour}"))
        self.console.print()
        groups = priority.most_urgent(result.findings)
        for number, group in enumerate(groups, 1):
            what = priority.heading(group[0])
            self.console.print(_safe(f"{number}. {what}", "bold"))
            # A threat may include several consequences, even at the same location.
            places = {(priority.attack(f), f.path, f.line): f for f in group}
            previous = None
            for (danger, _, _), finding in list(places.items())[:MAX_FIRST_PLACES]:
                if danger != previous:
                    self.console.print(Padding(_safe(danger), (0, 0, 0, 3)))
                    previous = danger
                self._places([finding], indent=3)
            self._more(len(places) - MAX_FIRST_PLACES, indent=3)
            self.console.print()
        rest = len(result.findings) - sum(map(len, groups))
        if rest:
            self.console.print(_safe(f"And {rest} more after these."))
        if not any(f.label is not Label.MANUAL_CHECK for f in result.findings):
            self.console.print(_safe("Before you ship, also try this yourself:", "bold"))
            for tip in priority.TRY_YOURSELF:
                self.console.print(Padding(_safe(f"- {tip}"), (0, 0, 0, 2)))

    def doors(self, doors: list[Door], warnings: list[str], name: str) -> None:
        """Who can open what. The doors to look at come first in each group."""
        if not self.fancy:
            print(report.doors_as_text(doors, warnings))
            return
        self._header(f"the doors of {printable_name(name)}")
        colours = {Opens.EVERYONE: "red", Opens.ACCOUNT: "yellow", Opens.CERTAIN: "green"}
        for who, heading in report.WHO.items():
            group = [door for door in doors if door.opens is who]
            if not group:
                continue
            style = f"bold {colours.get(who, 'magenta')}"
            self.console.print(_safe(f"{heading} ({len(group)})", style))
            unsure = who is Opens.UNSURE
            for indent, row in report.unsure_doors(group) if unsure else ((2, d) for d in group):
                if isinstance(row, Door):
                    self._door(row, indent)
                else:
                    style = "bold" if indent == 2 else ""
                    self.console.print(Padding(_safe(row, style), (0, 0, 0, indent)))
            self.console.print()
        self.console.print(Rule(style="dim"))
        for warning in warnings:
            self.console.print(_safe(f"! {report.for_github(printable_name(warning))}", "yellow"))
        self.console.print(_safe(f"{len(doors)} doors. {report.DOORS_NOTE}", "dim"))

    def _door(self, door: Door, indent: int) -> None:
        what = "" if door.does is Does.SHOWS else f"{door.does} data"
        name = _safe(printable_name(report.door_name(door)))
        self.console.print(Text.assemble(" " * indent, name, "  ", (what, "dim")))
        if door.look:
            place = _safe(report.door_place(door), "cyan")
            for note in (_safe(f"look at this: {door.look}", "bold yellow"), place):
                self.console.print(Padding(note, (0, 0, 0, indent + 2)))

    def finding(self, finding: Finding) -> None:
        if self.fancy:
            self._group([finding])
        else:
            print("\n" + report.finding_text(finding))

    def diff(self, diff: str) -> None:
        colours = {"+": "green", "-": "red", "@": "cyan"}
        for line in printable(diff).split("\n"):
            for row in diff_rows(line, self.console.width):
                if self.fancy:
                    # soft_wrap: only diff_rows breaks lines, and it marks where.
                    style = colours.get(line[:1], "dim")
                    self.console.print(Text(row, style=style), soft_wrap=True)
                else:
                    print(row)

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

    def footer(self, result: ScanResult, counts: bool = True) -> None:
        if not self.fancy:
            print(report.footer(result))
            return
        self.console.print(Rule(style="dim"))
        if counts:
            line = Text()
            for label, (symbol, words, colour) in LOOK.items():
                number = sum(f.label is label for f in result.findings)
                if number:
                    line.append(f"{symbol} {number} {words.lower()}   ", style=f"bold {colour}")
            self.console.print(line or _safe("No findings left to review.", "bold"))
        for line in comparison(result):
            self.console.print(_safe(line))
        self.console.print(_safe(f"{count(result)} dismissed.", "dim"))
        for warning in result.warnings:
            self.console.print(_safe(f"! {printable_name(warning)}", "yellow"))
        if result.warnings:
            self.console.print(_safe("INCOMPLETE: some things were not checked.", "bold yellow"))
        if result.test_files:
            self.console.print(_safe(report.about_tests(result), "dim"))
        if result.skipped:
            self.console.print(_safe(report.about_skipped(result), "dim"))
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
        self._more(len(findings) - MAX_PLACES)
        self.console.print()

    def _more(self, hidden: int, indent: int = 2) -> None:
        if hidden > 0:
            self.console.print(Padding(_safe(f"and {hidden} more", "dim"), (0, 0, 0, indent)))

    def _heading(self, finding: Finding) -> None:
        symbol, words, colour = LOOK[finding.label]
        label = (f"{symbol} {words}".ljust(16), f"bold {colour}")
        self.console.print(Text.assemble(label, (report.title(finding), "bold")))
        self.console.print(Padding(_safe(priority.attack(finding)), (0, 0, 0, 2)))

    def _places(self, findings: list[Finding], indent: int = 2) -> None:
        for f in findings:
            place = _safe(f"{printable_name(f.path)}:{f.line}{badge(f)}", "cyan")
            self.console.print(Padding(place, (0, 0, 0, indent)))

    def _next_steps(self, result: ScanResult, show: str) -> None:
        if not result.findings:
            return
        steps = [("breaksec prompt", "a text to paste into your AI tool, so that it fixes these")]
        if any(badge(f) for f in result.findings):
            steps.append(("breaksec dismiss ID", "hide a false alarm using its ID in brackets"))
        fixable = sum(f.label is Label.AUTO_FIX for f in result.findings)
        if fixable:
            meaning = f"BREAK may be able to fix {fixable} of these, and asks before each change"
            steps.append(("breaksec fix", meaning))
        steps.append(("breaksec doors", "who can open each page, action and table of your app"))
        if show == "first":
            steps.append(("breaksec scan --all", "every problem, at most 5 places for each"))
        if show != "details":
            steps.append(("breaksec scan --details", "what each problem means and how to fix it"))
        self.console.print()
        self.console.print(_safe("What now?", "bold"))
        for command, meaning in steps:
            self.console.print(Text.assemble(("  " + command.ljust(25), "cyan"), meaning))


def _groups(
    findings: Iterable[Finding], same: Callable[[Finding], tuple[str, ...]]
) -> list[list[Finding]]:
    """Put findings of the same kind together, the certain ones first."""
    groups: dict[tuple[str, ...], list[Finding]] = {}
    for f in findings:
        groups.setdefault(same(f), []).append(f)
    order = list(LOOK)
    return sorted(groups.values(), key=lambda g: order.index(g[0].label))


def use_safe_encoding() -> None:
    """Windows consoles may not support every character found in a repo."""
    sys.stdout.reconfigure(errors="backslashreplace")
