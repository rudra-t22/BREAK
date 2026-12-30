"""Print findings as text or JSON.

Reports never quote the matched code, because it may contain a secret.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from datetime import UTC, datetime

from breaksec.checks.secrets.t03_browser_secrets import secret_provider
from breaksec.dismissals import View, badge, comparison, count
from breaksec.doors import Does, Door, Opens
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
DOORS_NOTE = (
    "Is each door open to the right people? Only you know that. BREAK can miss a door or misread "
    "a check."
)


def _for_github(text: str) -> str:
    """GitHub obeys "##[" anywhere in a line of a log."""
    return text.replace("##[", "## [")


def door_name(door: Door) -> str:
    """The door's name, without a secret key that somebody wrote into its address."""
    pieces = re.split(r"([/ ?&=])", door.name)  # the signs stay, between the parts
    name = "".join("(secret hidden)" if secret_provider(part) else part for part in pieces)
    # A database address with its password has "/" inside, so no single part shows it.
    return "(secret hidden)" if secret_provider(name) else _for_github(name)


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


def name_for_ai(door: Door) -> str:
    """For JSON, which AI tools read: a name that could be a sentence to them is left out."""
    name = door_name(door)
    if _NO_NAME.fullmatch(name):
        return name
    words, theirs = _OWN_WORDS.fullmatch(name).groups()
    theirs_without_ours = theirs.replace("(secret hidden)", "")
    counts = [len(_WORD.findall(part)) for part in theirs_without_ours.split("/")]
    plain = _PLAIN_NAME.fullmatch(theirs_without_ours)
    if plain and max(counts) <= _WORDS_IN_PART and sum(counts) <= _WORDS_IN_NAME:
        return name
    return f"{words}(unusual name)"


def door_place(door: Door) -> str:
    return f"{_for_github(printable_name(door.path))}:{door.line}"


def doors_as_text(doors: list[Door], warnings: list[str]) -> str:
    lines = []
    for who, heading in WHO.items():
        group = [door for door in doors if door.opens is who]
        if group:
            lines += [f"{heading} ({len(group)})"]
            for door in group:
                look = f"  <- look at this: {door.look}" if door.look else ""
                what = "" if door.look or door.does is Does.SHOWS else f"  {door.does} data"
                name = printable_name(door_name(door))
                lines.append(f"  {name}{what}{look}  {door_place(door)}")
            lines.append("")
    lines += [f"warning: {printable_name(warning)}" for warning in warnings]
    lines.append(f"{len(doors)} door(s). {DOORS_NOTE}")
    return "\n".join(lines)


def doors_as_json(doors: list[Door], warnings: list[str]) -> str:
    found = [{**asdict(door), "name": name_for_ai(door), "look": door.look} for door in doors]
    text = json.dumps({"doors": found, "warnings": warnings, "note": DOORS_NOTE}, indent=2)
    # "\u0023" means "#" in JSON: paths keep their value, and GitHub sees no "##[".
    return text.replace("##[", "#\\u0023[")
