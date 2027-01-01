"""`scan` uses what `doors` works out: who can open each address of the app.

The rules look for known mistakes. Here BREAK compares the doors with each other instead. A door
that every account can open is odd if
- its address is in an area for staff, such as /organiser/buyers next to /organiser/prizes, or
- it shows the contact details of other people, or
- it changes one thing by its id, and nothing asks whose thing that is.

What a door is meant for is only known to the owner, so all of this is "manual-check". A door that
BREAK isn't sure about is no finding. The doors of the database are left to threat 14.

It also names the parts of the app that BREAK knows it can't judge, the same as `doors` does, so
that a scan with no findings doesn't end with exit code 0 there.
"""

from __future__ import annotations

import re
from collections import defaultdict
from functools import lru_cache
from itertools import pairwise

from breaksec.app_code import test_files
from breaksec.checks.auth._app_kind import is_admin_path
from breaksec.doors import Does, Door, Opens, javascript, python, tables
from breaksec.models import Finding, Label, Repo
from breaksec.priority import threat
from breaksec.safety import CODE_SUFFIXES, PYTHON_SUFFIXES

STAFF_DOOR = "breaksec.t01.staff-door-open"
CONTACTS = "breaksec.t01.contact-details-for-every-account"
ANY_OBJECT = "breaksec.t02.object-open-to-every-account"
# Open to everyone is another finding than open to every account. So if you dismiss "every account",
# and later the login is gone too, the finding comes back.
NO_LOGIN = "-without-login"
RULES = {STAFF_DOOR, CONTACTS, ANY_OBJECT, STAFF_DOOR + NO_LOGIN, ANY_OBJECT + NO_LOGIN}
# A door without a login can only be covered by a finding that says the same.
_NO_CHECK = {"breaksec.t01.admin-without-check", "breaksec.t01.python-unprotected-admin"}

_WHO = {
    Opens.EVERYONE: "Everyone can use this address without a login",
    Opens.ACCOUNT: "Everyone with an account can use this address",
}
_STAFF_MESSAGE = (
    "{who}, but it looks like a part of the app for staff: {why}. Check who may use it."
)
_CONTACTS_MESSAGE = (
    "Everyone with an account can use this, and it seems to show the e-mail address, phone number "
    "or birthday of other people. Nothing here asks who is looking. Check whether it is meant for "
    "staff only."
)
_OBJECT_MESSAGE = (
    "{who}. It {does} one thing by the id in the address, and BREAK saw nothing that asks whose "
    "thing it is, or for a role. Check whether everyone may do that with everybody's things."
)
_STAFF_GUIDANCE = (
    "If it is for staff, check their role on the server, in this page, route or action itself, and "
    "stop with status 403 for everybody else. Do it in the same way as the doors next to it. Run "
    "breaksec doors to see who can open each door. If every user may do this, dismiss the finding."
)
_OBJECT_GUIDANCE = (
    "Take the user from the session, never from the request, and add them to the query, such as "
    "where: { id, userId: user.id }. If only staff may do this, check their role on the server. "
    "If every user may do this with everybody's things, dismiss the finding."
)

_PLACEHOLDER = re.compile(r"<([^<>]*)>|\{([^{}]*)\}|\[([^\[\]]*)\]|:(\w+)")
# <pk>, [boardId], :user_id. Not a token, a date or a name: those are secret or public.
_AN_ID = re.compile(r"(?:^|_|:)(?:id|pk|uuid)$|[a-z]Id$")
_SAYS_NOTHING = re.compile(r"api|v\d+|app|functions|\(.*\)")  # the first parts of /api/v1/staff
_ADMIN = re.compile(r"(?i)(?:^|[-_])(?:super)?admin(?:istrator)?(?:$|[-_])|^back-?office$")
_NO_RULE = re.compile(r"\.py$|(?:^|/)supabase/functions/")
# role === "steward", role in ("steward", "chair"), requireSteward(), steward_only
_ROLE_TEXT = re.compile(
    r"\brole[\"'\])?]{0,3}\s?(?:[!=]==?|,|\bin\b)\s?[(\[{]?\s?"
    r"((?:[\"']\w{1,40}[\"'],?\s?){1,6})"
)
_ROLE_NAME = re.compile(
    r"\b(?:require|ensure|assert|must_?[bB]e|only)_?([A-Za-z]{3,30})\b"
    r"|\b([A-Za-z]{3,30}?)_?[oO]nly\b"
)
# Roles that everybody gets who signs up. Their area is no area for staff.
_USUAL_ROLE = re.compile(
    r"user|member|customer|client|guest|account|visitor|buyer|seller|student|patient|owner|auth"
    r"|login|session|read|write"
)
# Details of people, in a list of columns or as a property of a row: select("name, email"), b.email
_DETAIL = r"(?:e_?mail(?:_?address)?|phone(?:_?number)?|birth_?da(?:te|y)|date_?of_?birth)\b"
_NOT_COMPARED = r"(?!\s{0,5}=)"  # where email = ... only looks somebody up
_COLUMNS = re.compile(
    r"(?i)(?<![<\w/-])(?:select|values|only)\b(?:(?!\bfrom\b|\bwhere\b|[;<]).){0,300}?\b"
    + _DETAIL + _NOT_COMPARED, re.DOTALL,
)  # fmt: skip
_PROPERTY = re.compile(r"(?i)(?<![\w.])(\w{1,40})(?:[?!]?\.\w{1,40}){0,3}?[?!]?\." + _DETAIL
                       + _NOT_COMPARED)  # fmt: skip
# Not a row of somebody else: the visitor, a form, or the contact address of the company
_NOT_A_ROW = re.compile(
    r"(?i)(?:current_?)?user|me|viewer|profile|session|auth|account|self|this|req(?:uest)?|ctx|c"
    r"|body|form\w*|data|input|values|errors|params|props|state|settings|config|env|site|contact"
    r"|company|claims|token|payload|z|schema|\w+schema"
)
_RANK = {does: number for number, does in enumerate(Does)}
_MAX_ABOVE = 20  # lines
_MAX_CODE = 100_000  # characters of one door that are searched


class _Door:
    """A door with the parts of its address. `start` and `end`: its own code. `code`: everything up
    to the next door in the file, because what the door calls often stands below it."""

    def __init__(self, door: Door, start: int, end: int, code: str) -> None:
        self.door, self.start, self.end, self.code = door, start, end, code
        method, _, address = door.name.rpartition(" ")
        self.method = method
        named = door.kind in ("address", "page") and address.startswith("/")
        parts = [part for part in address.split("/") if part] if named else []
        while parts and _SAYS_NOTHING.fullmatch(parts[0]):
            parts = parts[1:]
        self.parts = parts
        self.area = parts[0].lower() if parts and not _PLACEHOLDER.search(parts[0]) else ""
        # /parcels and /parcels/:id: the area is a kind of thing, not a place for some people
        self.of_things = not parts[1:] or bool(_PLACEHOLDER.search(parts[1]))
        ids = [next(filter(None, m.groups()), "") for p in parts for m in _PLACEHOLDER.finditer(p)]
        self.has_id = any(map(_AN_ID.search, ids))

    @property
    def for_some(self) -> bool:
        return self.door.usually is Opens.CERTAIN

    @property
    def for_all(self) -> bool:
        """Everybody gets the same here: nothing depends on who is asking."""
        return self.door.usually in _WHO and not self.door.personal


def _first_line(lines: list[str], number: int, before: int) -> int:
    """Where the code of the door on this line really starts: at its decorators, or for
    TanStack's `handlers: { POST: ... }` at the route around it. `before`: the last door's line."""
    first, left = number, _indent(lines[number - 1])
    for n in range(number - 1, max(number - _MAX_ABOVE, before), -1):
        line = lines[n - 1]
        if not line.strip():
            break
        if _indent(line) < left:
            first, left = n, _indent(line)
        elif line.lstrip().startswith("@"):
            first = n
        elif _indent(line) == left and line.strip() != ")":  # ) ends a decorator
            break
    return first


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _code_end(text: str, start: int, end: int) -> int:
    """Where the code of a door really ends: before the next line that isn't further to the right.

    What follows can be a function that other doors use too.
    """
    lines = text[start:end].splitlines(keepends=True)
    left = _indent(lines[0])
    at, in_head = start, True
    for line in lines:
        word = line.strip()
        if word and _indent(line) <= left and not word.startswith((")", "}", "]")):
            # The decorators of Python, and the `def` below them
            if not in_head:
                break
            in_head = word.startswith("@")
        at += len(line)
    return start + len(text[start:at].rstrip())


_last: list[tuple[Repo, list[_Door]]] = []


def _doors_of(repo: Repo) -> list[_Door]:
    """All doors of the server code. closed_doors.py needs them too, so they are found only once."""
    if not _last or _last[0][0] is not repo:
        _last[:] = [(repo, _find_doors(repo))]
    return _last[0][1]


def _find_doors(repo: Repo) -> list[_Door]:
    tests = test_files(repo)
    doors = [*python.check(repo), *javascript.check(repo)]
    by_file: dict[str, list[Door]] = defaultdict(list)
    for door in dict.fromkeys(doors):
        if door.path in repo.files and door.path not in tests:
            by_file[door.path].append(door)
    found = []
    for path, group in sorted(by_file.items()):
        text = repo.files[path]
        starts, rows = [0, *(m.end() for m in re.finditer("\n", text))], text.split("\n")
        # For Python a lone carriage return ends a line too. So it can count more lines than we do.
        lines = sorted({min(door.line, len(rows)) for door in group})
        first = {
            line: starts[_first_line(rows, line, before) - 1]
            for before, line in pairwise([0, *lines])
        }
        ends = dict(zip(lines, [*(first[line] for line in lines[1:]), len(text)], strict=True))
        # Once per line: one function can be the code of thousands of doors.
        own = {line: _code_end(text, first[line], ends[line]) for line in lines}
        for door in sorted(group, key=lambda d: (d.line, _RANK[d.does], d.name, d.opens)):
            line = min(door.line, len(rows))
            start, end = first[line], ends[line]
            code = text[start : min(end, start + _MAX_CODE)]
            found.append(_Door(door, start, own[line], code))
    return found


def _roles(repo: Repo) -> set[str]:
    """The roles that the code of the app asks for, apart from the usual ones."""
    tests, found = test_files(repo), set()
    for path, text in repo.files.items():
        if path.endswith((*CODE_SUFFIXES, *PYTHON_SUFFIXES)) and path not in tests:
            for match in _ROLE_TEXT.finditer(text):
                found.update(re.findall(r"\w+", match[1].lower()))
            found.update((m[1] or m[2]).lower() for m in _ROLE_NAME.finditer(text))
    found = {role.removesuffix("s") for role in found}  # only_stewards
    return {role for role in found if not _USUAL_ROLE.fullmatch(role)}


class _Area:
    """What the doors have in common whose addresses start with the same word"""

    def __init__(self, doors: list[_Door]) -> None:
        changes = [one for one in doors if one.door.does in (Does.CHANGES, Does.DELETES)]
        self.of_things = any(one.of_things and one.door.kind != "page" for one in doors)
        self.closed = {tuple(one.parts) for one in doors if one.for_some}
        self.open = {tuple(one.parts) for one in doors if one.door.usually in _WHO}
        # Do some doors here ask for a role, or whose thing it is?
        self.guarded = any(one.for_some or one.door.personal for one in doors)
        self.guards_changes = any(one.for_some or one.door.personal for one in changes)
        # Does everybody get the whole list?
        self.listed = any(
            one.for_all and one.door.does is Does.READS and not one.has_id for one in doors
        )


def _staff_reason(one: _Door, area: _Area, roles: set[str]) -> str:
    """Why this address looks like a part of the app for staff, or ''"""
    if any(map(_ADMIN.search, one.parts)):
        return 'the word "admin" is in its address'
    if one.of_things:
        return ""
    if one.area.removesuffix("s") in roles:
        if one.area.endswith("s") and one.door.does is Does.READS:
            return ""  # /stewards/names tells who the stewards are
        return "its address has the name of a role that your code asks for elsewhere"
    if one.door.usually is Opens.EVERYONE and one.door.does is Does.READS:
        return ""  # /catalog/books can be for everyone, although /catalog/export is not
    if not area.of_things and area.closed and len(area.closed) >= len(area.open):
        return "other addresses that start in the same way are only for certain people"
    return ""


def _is_odd_object(one: _Door, area: _Area) -> bool:
    """Can everybody read or change one thing by its id, although the things belong to somebody?"""
    if not one.has_id:
        return False
    if one.door.does is Does.READS:  # if everybody gets the list, one of them is no secret either
        return one.door.usually is Opens.ACCOUNT and area.guarded and not area.listed
    # Without a login, it can be a small app in which nothing belongs to anybody, or a poll.
    return one.door.usually is Opens.ACCOUNT or area.guards_changes


def _shows_contacts(one: _Door) -> bool:
    if one.door.usually is not Opens.ACCOUNT or one.door.does is not Does.READS:
        return False
    if one.method not in ("", "GET", "ANY") or one.has_id:
        return False
    return _has_contacts(one.code)


@lru_cache(maxsize=1)  # several doors can have the same code: GET and HEAD, or two addresses
def _has_contacts(code: str) -> bool:
    rows = (match[1] for match in _PROPERTY.finditer(code))
    return bool(_COLUMNS.search(code)) or any(not _NOT_A_ROW.fullmatch(row) for row in rows)


def _finding(one: _Door, rule: str, message: str) -> Finding:
    cwe, owasp = "CWE-862: Missing Authorization", "API5:2023 Broken Function Level Authorization"
    guidance = _STAFF_GUIDANCE
    if rule == ANY_OBJECT:
        cwe = "CWE-639: Authorization Bypass Through User-Controlled Key"
        owasp, guidance = "API1:2023 Broken Object Level Authorization", _OBJECT_GUIDANCE
    place = one.door.path, one.door.line
    span = one.start, one.end
    if one.door.usually is Opens.EVERYONE:
        rule += NO_LOGIN
    does = one.door.does.value
    return Finding(rule, *place, message, guidance, Label.MANUAL_CHECK, cwe, owasp, *span, does)


def _judge(one: _Door, area: _Area, roles: set[str]) -> Finding | None:
    door = one.door
    if not one.for_all or door.does is Does.SHOWS or door.is_ordinary:
        return None
    if is_admin_path(door.path) and not _NO_RULE.search(door.path):
        return None  # threat 1 has a rule for these files, which knows more forms of a check
    who = _WHO[door.usually]
    if why := _staff_reason(one, area, roles):
        return _finding(one, STAFF_DOOR, _STAFF_MESSAGE.format(who=who, why=why))
    if _is_odd_object(one, area):
        does = {Does.READS: "shows", Does.CHANGES: "changes", Does.DELETES: "deletes"}[door.does]
        return _finding(one, ANY_OBJECT, _OBJECT_MESSAGE.format(who=who, does=does))
    if _shows_contacts(one):
        return _finding(one, CONTACTS, _CONTACTS_MESSAGE)
    return None


def check(repo: Repo) -> list[Finding]:
    doors, groups = _doors_of(repo), defaultdict(list)
    for one in doors:
        if one.area:
            groups[one.area].append(one)
    areas = {name: _Area(group) for name, group in groups.items()}
    roles, nothing = _roles(repo) if doors else set(), _Area([])
    found: dict[tuple[str, int], Finding] = {}
    # GET and DELETE on one line are one place to look at, and the worst one counts: first of all
    # one without a login. Of the others, _find_doors gives the one that deletes last.
    for one in sorted(doors, key=lambda one: one.door.usually is Opens.EVERYONE):
        finding = _judge(one, areas.get(one.area, nothing), roles)
        if finding:
            found[finding.path, finding.line] = finding
    return list(found.values())


def covers(other: Finding, door: Finding) -> bool:
    """Does this finding, in the code of the door, already say what the finding about the door says?

    Both have to be about the same question: who may come here (threat 1), or whose thing it is
    (threat 2). Reading somebody's thing says nothing about a door that changes or deletes one.
    """
    if threat(other) != threat(door):
        return False
    if door.rule_id.endswith(NO_LOGIN):
        return other.rule_id in _NO_CHECK
    return threat(door) == "t01" or not (
        "loads an object" in other.message and "shows" not in door.message
    )


def not_checked(repo: Repo) -> list[str]:
    # Of the database, only the certain case: Supabase is used and no SQL file creates a table.
    database = [note for note in tables.not_checked(repo) if "this app uses Supabase" in note]
    return javascript.other_gaps(repo) + database
