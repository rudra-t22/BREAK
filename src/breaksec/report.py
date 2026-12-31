"""Print findings as text or JSON.

Reports never quote the matched code, because it may contain a secret.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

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
    Opens.UNSURE: "NOT SURE: there is a check, but BREAK can't tell who gets through",
}
# Why BREAK isn't sure. {name} is a function in the repo, or "this check".
REASONS = {
    Reason.WAY_IN: "{name} has a second way in, where BREAK sees no login. Maybe it is for guests "
    "or for testing. Check who can use it, and when",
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
# What BREAK does know. The second list is for doors with a second way in.
AT_LEAST = {
    Opens.EVERYONE: "BREAK can't promise that you need an account",
    Opens.ACCOUNT: "You need an account, and maybe more",
}
ALL_OTHERS = {
    Opens.EVERYONE: "BREAK can't promise that all others need an account",
    Opens.ACCOUNT: "All others need an account",
    Opens.CERTAIN: "All others need a special role or key",
}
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
    """For JSON, which AI tools read: a name that could be a sentence to them is left out."""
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


def reason_text(why: Why) -> str:
    """BREAK's own sentence, with the name of the function and the place"""
    name = f"{printable_name(without_secrets(why.name))[:80]}()" if why.name else "this check"
    more = f" (and {why.more} more in the same function)" if why.more else ""
    return f"{REASONS[why.reason].format(name=name)}: {door_place(why)}{more}"


def what_is_known(door: Door) -> str:
    """For a door that BREAK isn't sure about, or "" if its reader gives no reasons"""
    if door.otherwise is None:
        return AT_LEAST.get(door.at_least, "")
    more = ", and maybe more" if door.otherwise is Opens.ACCOUNT and door.why[1:] else ""
    return ALL_OTHERS[door.otherwise] + more


def groups_by(key: Callable[[Door], Any], doors: list[Door]) -> list[list[Door]]:
    """First the doors where not even an account is sure, and then the largest groups"""
    groups: dict[Any, list[Door]] = {}
    for door in doors:
        groups.setdefault(key(door), []).append(door)
    return sorted(groups.values(), key=lambda g: (g[0].at_least is Opens.ACCOUNT, -len(g)))


def unsure_doors(doors: list[Door]) -> Iterator[tuple[int, str | Door]]:
    """(how far to the right, a line of text or a door). Each main reason comes once, below it
    what BREAK does know, and below that the doors. A door without a reason stands by itself."""
    known = [door for door in doors if door.why]
    yield from ((2, door) for door in doors if not door.why)
    for same_reason in groups_by(lambda d: d.why[0], known):
        yield 0, ""
        yield 2, reason_text(same_reason[0].why[0])
        for group in groups_by(lambda d: (d.why, d.at_least, d.otherwise), same_reason):
            text = what_is_known(group[0])
            yield 4, f"{text} ({len(group)})" if text else f"{len(group)} door(s)"
            yield from ((4, f"- {reason_text(why)}") for why in group[0].why[1:])
            yield from ((6, door) for door in group)


def door_line(door: Door) -> str:
    look = f"  <- look at this: {door.look}" if door.look else ""
    what = "" if door.look or door.does is Does.SHOWS else f"  {door.does} data"
    return f"{printable_name(door_name(door))}{what}{look}  {door_place(door)}"


def doors_as_text(doors: list[Door], warnings: list[str]) -> str:
    lines = []
    for who, heading in WHO.items():
        group = [door for door in doors if door.opens is who]
        if group:
            lines += [f"{heading} ({len(group)})"]
            rows = unsure_doors(group) if who is Opens.UNSURE else ((2, door) for door in group)
            for indent, row in rows:
                text = door_line(row) if isinstance(row, Door) else row
                lines.append(f"{' ' * indent}{text}")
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
