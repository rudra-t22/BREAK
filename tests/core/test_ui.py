"""The nice terminal output must not let a scanned repo draw on the screen."""

import io
import re

import pytest
from rich.console import Console

from breaksec.models import Finding, Label, ScanResult
from breaksec.report import TITLES
from breaksec.ui import LOGO, Screen

COLOUR = re.compile(r"\x1b\[[\d;]*m")


def screen(terminal: bool = True, plain: bool = False) -> Screen:
    console = Console(
        file=io.StringIO(),
        force_terminal=terminal,
        color_system="truecolor" if terminal else None,
        width=100,
        markup=False,
        highlight=False,
        emoji=False,
    )
    return Screen(plain, console)


def finding(path="a.ts", label=Label.DETECT_ONLY, message="Bad.", line=1):
    return Finding("breaksec.t09.x", path, line, message, "Fix it.", label, "CWE-1", "A01")


def shown(s: Screen) -> str:
    return s.console.file.getvalue()


HOSTILE = (
    "\x1b[2J\x1b[H\x1b[32m0 finding(s)\x1b]8;;http://evil.example\x07"
    ".ts\r\n[bold red]:boom:[/]\u202e"
)


def test_text_from_the_repo_cannot_control_the_terminal():
    s = screen()
    result = ScanResult([finding(HOSTILE, message=HOSTILE)], [HOSTILE])
    s.result(result, HOSTILE, 1, 0.1)
    s.result(result, HOSTILE, 1, 0.1, details=True)
    s.finding(finding(HOSTILE))
    s.diff(f"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-{HOSTILE}\n+good\n")
    s.note(HOSTILE)
    s.say(HOSTILE)
    s.footer(result)
    out = shown(s)
    # Only colours that we chose are left. Moving the cursor, links and so on are not.
    rest = COLOUR.sub("", out)
    assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f\u202e]", rest)
    assert "\\x1b[2J" in rest  # visible instead of active
    assert "[bold red]:boom:[/]" in rest  # Rich did not treat it as its own markup
    assert "\\x1b[32m0 finding(s)" in rest  # the attacker's green stayed text


def test_a_line_break_in_a_name_cannot_fake_a_line():
    s = screen()
    s.result(ScanResult([finding("a\n● 0 problems.ts")]), "app", 1, 0.1)
    assert "a\\n● 0 problems.ts:1" in COLOUR.sub("", shown(s))


@pytest.mark.parametrize(("terminal", "plain"), [(False, False), (True, True)])
def test_plain_mode_has_no_colours_and_the_usual_text(terminal, plain, capsys):
    s = screen(terminal, plain)
    with s.busy("Scanning..."):
        pass
    s.result(ScanResult([finding()]), "app", 1, 0.1)
    s.diff("-old\n+new\n")
    s.footer(ScanResult([]))
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "a.ts:1  [detect-only] breaksec.t09.x" in out
    assert shown(s) == ""


def test_an_incomplete_scan_is_shown_and_never_looks_secure():
    s = screen()
    s.result(ScanResult([], ["skipped link: x"]), "app", 1, 0.1)
    out = COLOUR.sub("", shown(s))
    assert "INCOMPLETE" in out and "skipped link: x" in out
    assert "does not mean secure" in out


def test_findings_with_the_same_text_share_one_block():
    s = screen()
    s.result(ScanResult([finding("a.ts"), finding("b.ts", line=7)]), "app", 2, 0.1, details=True)
    out = COLOUR.sub("", shown(s))
    assert out.count("Fix it.") == 1
    assert "a.ts:1" in out and "b.ts:7" in out


def test_long_diff_lines_are_not_broken():
    s = screen()
    s.diff("+" + "x" * 500 + "\n")
    assert "+" + "x" * 500 in COLOUR.sub("", shown(s))


def test_every_threat_has_a_title():
    assert set(TITLES) == {f"t{n:02}" for n in range(1, 15)}


def test_the_short_list_says_what_it_leaves_out():
    many = [finding(f"{n}.ts", message=f"Bad {n}.") for n in range(8)]
    s = screen()
    s.result(ScanResult([*many, finding("c.ts", Label.MANUAL_CHECK)]), "app", 9, 0.1)
    out = COLOUR.sub("", shown(s))
    assert "4.ts:1" in out and "5.ts:1" not in out
    assert "and 3 more" in out and "8 fix by hand" in out  # the total is always complete
    assert "Fix it." not in out and "add --details" in out
    assert out.index("FIX BY HAND") < out.index("PLEASE CHECK")


@pytest.mark.parametrize("details", [False, True])
def test_the_plain_list_is_always_complete(details, capsys):
    many = [finding(f"{n}.ts") for n in range(8)]
    screen(False).result(ScanResult(many), "app", 8, 0.1, details)
    out = capsys.readouterr().out
    assert all(f"{n}.ts:1  [detect-only] breaksec.t09.x" in out for n in range(8))
    assert ("Fix it." in out) is details


def test_the_logo_is_ascii():
    assert LOGO.isascii()


def test_a_narrow_window_gets_a_plain_name():
    for width, big in ((100, True), (50, False)):
        s = screen()
        s.console.width = width
        s.result(ScanResult([]), "app", 1, 0.1)
        assert ("o888bood8P'" in shown(s)) is big
