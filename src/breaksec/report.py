"""Print findings as text or JSON.

Reports never quote the matched code, because it may contain a secret.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import asdict
from datetime import UTC, datetime

from breaksec.checks.secrets.t03_browser_secrets import may_hold_key
from breaksec.dismissals import View, badge, comparison, count
from breaksec.doors import Does, Door, Opens, Reason, Why
from breaksec.models import Finding, ScanResult
from breaksec.priority import attack
from breaksec.safety import printable, printable_name

# Threat number -> a short name for people
TITLES = {
    "t01": "Admin access checks",
    "t02": "Data opened by an id from the request",
    "t03": "Secret key where others can see it",
    "t04": "Price decided by the customer",
    "t05": "Quantity can be negative",
    "t06": "Payment that can be faked",
    "t07": "Code that can be used twice",
    "t08": "User can make themselves an admin",
    "t09": "Guessable login code",
    "t10": "AI instructions or output",
    "t11": "Unsafe page content",
    "t12": "Unsafe file upload",
    "t13": "Secret file and Git",
    "t14": "Database access rules",
}
# Rules that need a clearer name than their threat has
RULE_TITLES = {
    "breaksec.t11.python-template-injection": "Unsafe server template",
    "breaksec.t12.upload-no-size-limit": "Missing upload size limit",
    "breaksec.t12.upload-no-type-check": "Missing file type check",
    "breaksec.t13.env-file-tracked": "Secret file is saved in Git",
    "breaksec.t13.env-not-ignored": "Secret file is not in .gitignore",
}
DISCLAIMER = "BREAK looks for specific known mistakes. A clean result does not mean secure."


def title(f: Finding) -> str:
    return RULE_TITLES.get(f.rule_id) or TITLES.get(f.rule_id.split(".")[1], f.rule_id)


def finding_text(f: Finding) -> str:
    return (
        f"{printable_name(f.path)}:{f.line}  [{f.label}] {f.rule_id}{badge(f)}\n"
        f"    {title(f)}\n    {attack(f)}\n"
        f"    {printable(f.message)}\n"
        f"    What to do: {printable(f.guidance)}\n"
        f"    {f.cwe} | {f.owasp}\n"
    )


def as_text(result: ScanResult, details: bool = False) -> str:
    """A summary per finding, or with `details` also what is wrong and what to do."""
    if details:
        return "\n".join([*(finding_text(f) for f in result.findings), footer(result)])
    lines = [
        f"{printable_name(f.path)}:{f.line}  [{f.label}] {f.rule_id}  {title(f)}{badge(f)}"
        f"\n    {attack(f)}"
        for f in result.findings
    ]
    if lines:
        lines.append("\nAdd --details to see what each one means and how to fix it.")
    return "\n".join([*lines, footer(result)])


def footer(result: ScanResult) -> str:
    """Warnings and the total. Every command prints this, so nothing is skipped silently."""
    lines = [f"warning: {printable_name(w)}" for w in result.warnings]
    lines += comparison(result)
    lines.append(f"{count(result)} dismissed.")
    if result.test_files:
        lines.append(about_tests(result))
    if result.skipped:
        lines.append(about_skipped(result))
    if result.warnings:
        lines.append("INCOMPLETE: some things were not checked. See the warnings above.")
    new = "new " if isinstance(result, View) and result.since else ""
    lines.append(f"{len(result.findings)} {new}finding(s). {DISCLAIMER}")
    return "\n".join(lines)


def about_skipped(result: ScanResult) -> str:
    names = ", ".join(map(printable_name, result.skipped[:3]))
    more = f" and {len(result.skipped) - 3} more" if len(result.skipped) > 3 else ""
    return (
        f"Not scanned, because they look like a tool's own folders: {names}{more}. "
        "If one holds your own code, rename it."
    )


def about_tests(result: ScanResult) -> str:
    number = result.test_files
    return f"{number} test file(s) were searched for secret keys only: visitors never run them."


def as_json(result: ScanResult) -> str:
    data = {
        "findings": [{**asdict(f), "attack": attack(f)} for f in result.findings],
        "warnings": result.warnings,
        "test_files": result.test_files,
        "skipped": list(result.skipped),
        "note": DISCLAIMER,
        "dismissed": count(result),
    }
    if isinstance(result, View) and result.changed:
        made = result.since
        data["compared_with"] = datetime.fromtimestamp(made, UTC).isoformat() if made else None
        data["older"] = result.older
    return json.dumps(data, indent=2)


WHO = {
    Opens.EVERYONE: "EVERYONE can open these, without a login",
    Opens.ACCOUNT: "ANYONE WITH AN ACCOUNT can open these",
    Opens.CERTAIN: "ONLY CERTAIN PEOPLE can open these",
    Opens.UNSURE: "NOT SURE: there is a check, but BREAK can't tell what it proves",
}
# Why BREAK isn't sure. {name} is a function in the repo, or "this check".
REASONS = {
    Reason.WAY_IN: "{name} has a second way in, where BREAK sees no login. Find out who can use "
    "it, and when: in the worst case that is everyone. Maybe it is only for guests or for testing",
    Reason.LOGIN: "BREAK can't follow how {name} finds out who is asking",
    Reason.UNCHECKED: "A login token is read here, and BREAK can't tell if it is checked",
    Reason.TOO_MUCH: "This is too much code for BREAK to follow to the end",
    Reason.MISSING: "BREAK can't find the code of {name}",
    Reason.LINK: "This asks for a link, code or token that isn't a login. Whoever has it gets in",
    Reason.PERMISSION: "This asks for a permission or a detail, and BREAK can't tell who has it",
    Reason.STATE: "Some accounts are sent away here with a conflict (409)",
    Reason.ROLES: "There are several ways through here, for different people. Together that may be "
    "everybody",
    Reason.ADDRESS: "This check depends on the address, and BREAK can't tell what that means here",
    Reason.ELSEWHERE: "BREAK can't tell if {name} also runs for this door",
    Reason.SETTINGS: "No permissions are written here, so the settings of the app decide",
    Reason.MENU: "The menu of the app decides who sees this page",
    Reason.LIBRARY: "BREAK can't read the code behind this door, or it comes from a package",
    Reason.CHECK: "BREAK can't tell what {name} proves",
}
NEEDS_MORE = "AN ACCOUNT IS NEEDED, and maybe more. BREAK can't tell what"
SHORT = {
    Opens.EVERYONE: "EVERYONE",
    Opens.ACCOUNT: "ANYONE WITH AN ACCOUNT",
    Opens.CERTAIN: "ONLY CERTAIN PEOPLE",
    Opens.UNSURE: "NOT SURE",
}
AND_MORE = "MAYBE ONLY SOME PEOPLE WITH AN ACCOUNT"
OR_SECOND_WAY = ", or anyone who can use the second way in"
AND_SECOND_WAY = ", and there is a second way in too"
DOORS_NOTE = (
    "Is each door open to the right people? Only you know that. BREAK can miss a door or misread "
    "a check."
)


def for_github(text: str) -> str:
    """GitHub obeys "##[" anywhere in a line of a log."""
    return text.replace("##[", "## [")


def door_name(door: Door) -> str:
    return without_secrets(door.name)


def without_secrets(name: str) -> str:
    """The name of a door, without a secret key that somebody wrote into its address."""
    pieces = re.split(r"([/ ?&=])", name)  # the signs stay, between the parts
    name = "".join("(secret hidden)" if may_hold_key(part) else part for part in pieces)
    # A database address with its password has "/" inside, so no single part shows it.
    return "(secret hidden)" if may_hold_key(name) else for_github(name)


# The words that BREAK itself puts before the name from the repo, such as "POST " or
# "read and add to table ". The rest of the name is the repo's.
_OWN_WORDS = re.compile(
    r"((?:[A-Z]+ |form in |(?:read|add to|change|delete from|call)\b[a-z ,]*?"
    r"(?:table|view|function|collection|database path|storage folder|storage bucket) )?)(.*)",
    re.DOTALL,
)
_NO_NAME = re.compile(
    r"[a-z ,]+ (?:every collection|the whole Realtime Database|all uploaded files|uploaded files)"
)
# No spaces or quotes, and the signs that addresses use
_PLAIN_NAME = re.compile(r"[\w.\-\[\]()@$+:<>{}*~%/?=&|^!,;]{0,200}", re.ASCII)
_WORDS_IN_PART, _WORDS_IN_NAME = 6, 12
# A word, also inside camelCase: "deleteTheUsers" is three words (as in prompt.py).
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


def name_for_ai(name: str) -> str:
    """For JSON and for names of functions: AI tools read them. A name that could be a sentence to
    them is left out."""
    name = without_secrets(name)
    if _NO_NAME.fullmatch(name):
        return name
    words, theirs = _OWN_WORDS.fullmatch(name).groups()
    theirs_without_ours = theirs.replace("(secret hidden)", "")
    counts = [len(_WORD.findall(part)) for part in theirs_without_ours.split("/")]
    plain = _PLAIN_NAME.fullmatch(theirs_without_ours)
    if plain and max(counts) <= _WORDS_IN_PART and sum(counts) <= _WORDS_IN_NAME:
        return name
    return f"{words}(unusual name)"


def door_place(door: Door | Why) -> str:
    return f"{for_github(printable_name(door.path))}:{door.line}"


def function_name(why: Why) -> str:
    """AI tools read the text too, so a name that could be a sentence to them is left out."""
    if not why.name:
        return "this check"
    name = name_for_ai(why.name)
    unusual = name.endswith("(unusual name)")
    return "a function with an unusual name" if unusual else f"{printable_name(name)[:80]}()"


def place_text(why: Why) -> str:
    more = f" and {why.more} more place(s) in it" if why.more else ""
    return f"{function_name(why)} ({door_place(why)}{more})"


def reason_text(why: Why) -> str:
    """BREAK's own sentence, with the name of the function and the place"""
    return f"{REASONS[why.reason].format(name=function_name(why))}: {door_place(why)}"


def second_ways(doors: list[Door]) -> dict[Why, list[Door]]:
    """Each second way into the app, and the doors that it opens"""
    found: dict[Why, list[Door]] = {}
    for door in doors:
        for why in door.why:
            if why.reason is Reason.WAY_IN:
                found.setdefault(why, []).append(door)
    return found


def way_in_lines(doors: list[Door]) -> list[str]:
    """The warning at the top, with the headings of the doors that it is about"""
    lines = []
    for why, opened in second_ways(doors).items():
        groups = [f"{short} ({len(group)})" for short, _, group in _groups(opened)]
        lines += [
            f"WARNING: there is a second way in, to {len(opened)} of the {len(doors)} doors",
            f"  {place_text(why)} can let somebody in where BREAK sees no login.",
            "  Find out who can use it, and when: in the worst case that is everyone. Maybe it is "
            "only for guests or for testing.",
            f"  It opens doors in these groups below: {', '.join(groups)}.",
        ]
    return lines


def _groups(doors: list[Door]) -> Iterator[tuple[str, Opens, list[Door]]]:
    """(the short heading, who can open them, the doors)"""
    needs = (Opens.ACCOUNT, Opens.CERTAIN)
    more = [d for d in doors if d.usually is Opens.UNSURE and (d.otherwise or d.at_least) in needs]
    for who, short in SHORT.items():
        if who is Opens.UNSURE and more:
            yield AND_MORE, who, more
        group = [door for door in doors if door.usually is who and door not in more]
        if group:
            yield short, who, group


def door_sections(doors: list[Door]) -> Iterator[tuple[Opens, str, list[Door]]]:
    """(who, the heading, the doors): everyone, any account, certain people, and what isn't sure.
    Doors with a second way in have a heading that says so. They are never called closed."""
    for short, who, group in _groups(doors):
        if ways := [door for door in group if door.otherwise]:
            words = AND_SECOND_WAY if short == SHORT[Opens.UNSURE] else OR_SECOND_WAY
            yield Opens.UNSURE, short + words, ways
        if others := [door for door in group if not door.otherwise]:
            yield who, NEEDS_MORE if short == AND_MORE else WHO[who], others


def section_rows(doors: list[Door]) -> Iterator[tuple[int, str | Door]]:
    """(how far to the right, a line of text or a door). Doors with the same reasons stand
    together, so that each reason is read once."""
    groups: dict[tuple[Why, ...], list[Door]] = {}
    for door in doors:
        groups.setdefault(door.other_reasons, []).append(door)
    # Doors without a reason first, or they would seem to belong to the reason above them.
    for reasons, group in sorted(groups.items(), key=lambda g: (bool(g[0]), -len(g[1]))):
        yield from ((2, f"{reason_text(why)}") for why in reasons)
        yield from ((4 if reasons else 2, door) for door in group)


def door_line(door: Door) -> str:
    look = f"  <- look at this: {door.look}" if door.look else ""
    what = "" if door.look or door.does is Does.SHOWS else f"  {door.does} data"
    return f"{printable_name(door_name(door))}{what}{look}  {door_place(door)}"


def doors_as_text(doors: list[Door], warnings: list[str]) -> str:
    lines = way_in_lines(doors)
    if lines:
        lines.append("")
    for _, heading, group in door_sections(doors):
        lines.append(f"{heading} ({len(group)})")
        for indent, row in section_rows(group):
            lines.append(" " * indent + (door_line(row) if isinstance(row, Door) else row))
        lines.append("")
    lines += [f"warning: {for_github(printable_name(warning))}" for warning in warnings]
    lines.append(f"{len(doors)} door(s). {DOORS_NOTE}")
    return "\n".join(lines)


def door_as_data(door: Door) -> dict:
    data = {**asdict(door), "name": name_for_ai(door.name), "look": door.look}
    data["why"] = [
        {
            **asdict(why),
            "name": name_for_ai(why.name),
            "meaning": REASONS[why.reason].format(
                name="this function" if why.name else "this check"
            ),
        }
        for why in door.why
    ]
    return data


def doors_as_json(doors: list[Door], warnings: list[str]) -> str:
    found = [door_as_data(door) for door in doors]
    text = json.dumps({"doors": found, "warnings": warnings, "note": DOORS_NOTE}, indent=2)
    # "\u0023" means "#" in JSON: paths keep their value, and GitHub sees no "##[".
    return text.replace("##[", "#\\u0023[")
