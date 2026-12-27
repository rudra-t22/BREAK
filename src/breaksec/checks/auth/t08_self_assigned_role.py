"""Threat 8: a visitor makes themselves an admin by adding a field to a request.

1. The whole request goes into a user table: `update({ ...body })`, `data: body`.
2. The role itself comes from the request: `role: body.role`, `updates.role = body.role`.
3. A sign-up form chooses the role in Supabase's user metadata.
4. Server code passes a role from the request to Supabase's or Clerk's user administration.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import partial

from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import bound_names, find_declaration, is_code, parse
from breaksec.checks.auth._t01_request import Request
from breaksec.checks.auth._t02_database import entries, queries
from breaksec.checks.auth.t01_admin import is_admin_path
from breaksec.models import Finding, Label, Repo

_USERS = re.compile(r"(?i)(?:user|profile|account|member|membership|employee|staff|admin|role)s?$")
_ROLE = re.compile(
    r"(?i)^(?:(?:user|account|member)_?)?(?:roles?|role_?id|permissions?|access_?level)$"
    r"|^(?:is_?)?(?:super_?)?(?:admin|superuser|staff|moderator)$"
)
_FIRST_WORD = re.compile(r"[\s\[]*(\w{0,80})")
_SPREAD = re.compile(r"\.\.\.\s*")
_SET_LATER = re.compile(r"\b(\w{1,80})\.(\w{1,80})\s*=(?!=)\s*")  # updates.role = body.role
_SIGN_UP = re.compile(r"\.auth\s*\.\s*(?:admin\s*\.\s*)?(?:signUp|updateUser|createUser)\s*(?=\()")
_ADMIN_UPDATE = re.compile(  # Supabase's updateUserById, Clerk's updateUser and ...Metadata
    r"\.\s*(?:updateUserById|updateUserMetadata|users\s*\.\s*updateUser)\s*(?=\()"
)
_METADATA = re.compile(
    r"\b(?:data|user_metadata|app_metadata|(?:public|private|unsafe)Metadata)\s*:\s*(?=\{)"
)
# x === "seller" ? "seller" : "buyer" can only give one of our own two values
_EITHER = re.compile(r"[^;?{}\n]{1,200}\s*\?\s*[\"'](\w{1,40})[\"']\s*:\s*[\"'](\w{1,40})[\"']")
_ADMIN_VALUE = re.compile(r"(?i)admin|super|staff|owner|moderator|root")
_CONSTANT = re.compile(r"\s*(?:[\"'`\d]|true\b|false\b|null\b|undefined\b)")
_PLAIN_VALUE = re.compile(
    r"\s*(?:\w{1,80}[?!]?\.){0,5}(\w{1,80})!?\s*(?:as\s|\|\||\?\?|[,;}\n)]|$)"
)
# ["buyer", "seller"].includes(role)
_ALLOWED = re.compile(r"([^\n;]{0,200})\.includes\(\s*(?:[\w?!]{1,80}\.){0,5}(\w{1,80})")
_KEEPS_EXTRA = re.compile(
    r"\.(?:passthrough|loose|catchall)\(|\blooseObject\(|\bz\.(?:any|record)\("
)
_SCHEMA_FIELD = re.compile(r"(\w{1,80})\s*:\s*([^\n]{0,300})")

_MESSAGES = {
    "request-copied-into-user": (
        "This copies everything in the request into a user record. A visitor can add fields that "
        'your form doesn\'t have, such as "role": "admin", and give themselves rights.'
    ),
    "role-from-request": (
        "The visitor's own request decides this role, so anyone can make themselves an admin."
    ),
    "role-in-user-metadata": (
        "The sign-up form decides this role. A visitor can change the form's values, and also "
        "their own user_metadata later, so they can choose any role."
    ),
}
_GUIDANCE = (
    "Copy only the fields a user may change, by name: { name: body.name, bio: body.bio }. A "
    "zod schema without a role also works, but not with .passthrough(). Set the role on the "
    "server to a fixed value, and let only an existing admin change it. In Supabase, keep "
    "roles in a table that users can't write to, or in app_metadata, never in user_metadata."
)


def _schema_keeps_role(repo: Repo, path: str, schema: str) -> bool:
    """Does a zod schema accept a role? Unknown schemas get the benefit of the doubt."""
    place = find_declaration(repo, path, schema)
    if not place:
        return False
    file, piece = place
    code = parse(repo.files[file]).code[piece.start : piece.end]
    for field in _SCHEMA_FIELD.finditer(code):
        limited = re.search(r"enum\(|literal\(", field[2]) and "admin" not in field[2].lower()
        if _ROLE.match(field[1]) and not limited:
            return True
    return bool(_KEEPS_EXTRA.search(code))


def _harmless(request: Request, start: int, end: int) -> set[str]:
    """Names whose role is not the visitor's choice: checked with a list, left out or constant."""
    code = request.source.code
    names = {m[2] for m in _ALLOWED.finditer(code, start, end) if "admin" not in m[1]}
    names |= {name for name, at in request.values.items() if _CONSTANT.match(code, at)}
    for name, at in request.values.items():
        either = _EITHER.match(code, at)
        if either and not _ADMIN_VALUE.search(either[1] + " " + either[2]):
            names.add(name)
    for target, _ in request.assigned:  # const { role, ...rest } = body
        if "..." in target and any(map(_ROLE.match, bound_names(target)[:-1])):
            names.add(bound_names(target)[-1])
    return names


def _check_object(
    request: Request, opener: int, harmless: set[str], sign_up: bool = False
) -> Iterator[tuple[int, str]]:
    """Look inside `{ name, role: body.role, ...body }`."""
    source, code = request.source, request.source.code
    roles = [entry for entry in entries(source, opener) if _ROLE.match(entry[0])]
    for _, start, value in roles:
        plain = _PLAIN_VALUE.match(code, value)
        # In a sign-up, a role that isn't constant comes from the form, by whatever route.
        chosen = request.has(value) or (sign_up and plain and not _CONSTANT.match(code, value))
        if chosen and not (plain and plain[1] in harmless):
            yield start, "role-in-user-metadata" if sign_up else "role-from-request"
    for spread in _SPREAD.finditer(code, opener, source.pairs.get(opener, opener)):
        name = _FIRST_WORD.match(code, spread.end())[1]
        # { ...body, role: "user" } sets the role after the copy, so ours wins.
        replaced = any(start > spread.end() for _, start, _ in roles)
        if not (source.is_client or replaced or name in harmless) and request.has(spread.end()):
            yield spread.start(), "request-copied-into-user"


def _check_piece(access: Access, path: str, start: int, end: int) -> Iterator[tuple[int, str]]:
    """(position, kind of mistake) for each mistake in one function."""
    source = parse(access.repo.files[path])
    code = source.code
    users = [query for query in queries(source, start, end) if _USERS.search(query.table)]
    stored = [at for query in users for at in query.stored]
    sign_ups = [match.end() + 1 for match in _SIGN_UP.finditer(source.bare, start, end)]
    updates = [match.end() + 1 for match in _ADMIN_UPDATE.finditer(source.bare, start, end)]
    if not (stored or sign_ups or updates) or access.level(path, start, end) is Level.ADMIN:
        return
    request = Request(source, start, end, partial(_schema_keeps_role, access.repo, path))
    harmless = _harmless(request, start, end)
    names = set()
    for position in stored + sign_ups:
        word = _FIRST_WORD.match(code, position)
        value = request.values.get(word[1], 0)  # const updates = { role }; ...update(updates)
        at = value if code[value : value + 1] == "{" else word.start(1)
        if position in sign_ups:
            for block in _METADATA.finditer(code, at, source.pairs.get(at, at)):
                yield from _check_object(request, block.end(), harmless, sign_up=True)
        elif code[at : at + 1] == "{":
            names.add(word[1])
            yield from _check_object(request, at, harmless)
        elif not source.is_client and word[1] not in harmless and request.has(at):
            yield at, "request-copied-into-user"
    for position in updates:  # position - 1 is the call's "("
        for block in _METADATA.finditer(code, position, source.pairs.get(position - 1, position)):
            yield from _check_object(request, block.end(), harmless)
    for match in _SET_LATER.finditer(code, start, end):
        if match[1] in names and _ROLE.match(match[2]) and request.has(match.end()):
            yield match.start(), "role-from-request"


def check(repo: Repo) -> list[Finding]:
    access = Access(repo)
    findings = {}
    cwe = "CWE-915: Mass Assignment"
    owasp = "API3:2023 Broken Object Property Level Authorization"
    for path in repo.files:
        if not is_code(path) or is_admin_path(path):  # threat 1 looks at /admin
            continue
        source = parse(repo.files[path])
        for piece in source.pieces:
            for position, kind in _check_piece(access, path, piece.start, piece.end):
                rule, line, message = f"breaksec.t08.{kind}", source.line(position), _MESSAGES[kind]
                findings[path, line] = Finding(
                    rule, path, line, message, _GUIDANCE, Label.DETECT_ONLY, cwe, owasp
                )
    return list(findings.values())
