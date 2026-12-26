"""Threat 8: a visitor makes themselves an admin by adding a field to a request.

1. The whole request goes into a user table: `update({ ...body })`, `data: body`.
2. The role itself comes from the request: `role: body.role`, `updates.role = body.role`.
3. A sign-up form chooses the role in Supabase's user metadata.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import (
    Piece,
    Source,
    assignments,
    bound_names,
    find_declaration,
    is_code,
    parse,
)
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
_METADATA = re.compile(r"\b(?:data|user_metadata|app_metadata)\s*:\s*(?=\{)")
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


def _harmless(source: Source, piece: Piece, request: Request) -> set[str]:
    """Names whose role is not the visitor's choice: checked with a list, left out or constant."""
    code, span = source.code, (piece.start, piece.end)
    names = {m[2] for m in _ALLOWED.finditer(code, *span) if "admin" not in m[1]}
    names |= {name for name, at in request.values.items() if _CONSTANT.match(code, at)}
    for target, _ in assignments(source, *span):  # const { role, ...rest } = body
        if "..." in target and any(map(_ROLE.match, bound_names(target)[:-1])):
            names.add(bound_names(target)[-1])
    return names


def _check_piece(access: Access, path: str, piece: Piece) -> Iterator[tuple[int, str]]:
    """(position, kind of mistake) for each mistake in one function."""
    source = parse(access.repo.files[path])
    code = source.code
    users = [q for q in queries(source, piece.start, piece.end) if _USERS.search(q.table)]
    stored = [at for query in users for at in query.stored]
    sign_ups = [m.end() + 1 for m in _SIGN_UP.finditer(source.bare, piece.start, piece.end)]
    if not stored and not sign_ups:
        return
    if access.level(path, piece.start, piece.end) is Level.ADMIN:
        return
    keeps_role = lambda schema: _schema_keeps_role(access.repo, path, schema)  # noqa: E731
    request = Request(source, piece.start, piece.end, keeps_role)
    if source.is_client:  # there, a form's fields are kept in React state
        for target, at in assignments(source, piece.start, piece.end):
            if code.startswith(("useState", "React.useState"), at):
                request.names.update(bound_names(target))
    harmless = _harmless(source, piece, request)

    def object_at(position: int) -> tuple[str, int]:
        """(the variable, where its object starts); follows `const updates = { role }`."""
        word = _FIRST_WORD.match(code, position)
        value = request.values.get(word[1], 0)
        return word[1], value if code[value] == "{" else word.start(1)

    for name, at in map(object_at, stored):
        if code[at : at + 1] == "{":
            yield from _check_object(source, at, request, harmless)
        elif not source.is_client and name not in harmless and request.has(at):
            yield at, "request-copied-into-user"
    names = {object_at(at)[0] for at in stored} - {""}
    for match in _SET_LATER.finditer(code, piece.start, piece.end):
        if match[1] in names and _ROLE.match(match[2]) and request.has(match.end()):
            yield match.start(), "role-from-request"
    for _, at in map(object_at, sign_ups):
        for block in _METADATA.finditer(code, at, source.pairs.get(at, at)):
            for name, start, value in entries(source, block.end()):
                plain = _PLAIN_VALUE.match(code, value)
                chosen = request.has(value) or (plain and not _CONSTANT.match(code, value))
                if _ROLE.match(name) and chosen and not (plain and plain[1] in harmless):
                    yield start, "role-in-user-metadata"


def _check_object(
    source: Source, opener: int, request: Request, harmless: set[str]
) -> Iterator[tuple[int, str]]:
    """Look inside `{ name, role: body.role, ...body }`."""
    roles = [entry for entry in entries(source, opener) if _ROLE.match(entry[0])]
    for name, start, value in roles:
        if name not in harmless and request.has(value):
            yield start, "role-from-request"
    for spread in _SPREAD.finditer(source.code, opener, source.pairs.get(opener, opener)):
        name = _FIRST_WORD.match(source.code, spread.end())[1]
        # { ...body, role: "user" } sets the role after the copy, so ours wins.
        replaced = any(start > spread.end() for _, start, _ in roles)
        if not (source.is_client or replaced or name in harmless) and request.has(spread.end()):
            yield spread.start(), "request-copied-into-user"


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
            for position, kind in _check_piece(access, path, piece):
                rule, line, message = f"breaksec.t08.{kind}", source.line(position), _MESSAGES[kind]
                findings[path, line] = Finding(
                    rule, path, line, message, _GUIDANCE, Label.DETECT_ONLY, cwe, owasp
                )
    return list(findings.values())
