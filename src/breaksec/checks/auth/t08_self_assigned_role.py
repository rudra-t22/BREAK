"""Threat 8: a visitor makes themselves an admin by adding a field to a request.

1. The whole request goes into a user table: `update({ ...body })`, `data: body`.
2. The role itself comes from the request: `role: body.role`.
3. A sign-up form chooses the role in Supabase's user metadata.
"""

from __future__ import annotations

import re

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

WHOLE = "breaksec.t08.request-copied-into-user"
ROLE = "breaksec.t08.role-from-request"
METADATA = "breaksec.t08.role-in-user-metadata"

_USERS = re.compile(r"(?i)(?:user|profile|account|member|membership|employee|staff|admin|role)s?$")
_ROLE = re.compile(
    r"(?i)^(?:(?:user|account|member)_?)?(?:roles?|role_?id|permissions?|access_?level)$"
    r"|^(?:is_?)?(?:super_?)?(?:admin|superuser|staff|moderator)$"
)
_WORD = re.compile(r"\s*(\w{0,80})")
_SPREAD = re.compile(r"\.\.\.\s*")
_SIGN_UP = re.compile(r"\.auth\s*\.\s*(?:admin\s*\.\s*)?(?:signUp|updateUser|createUser)\s*(?=\()")
_METADATA = re.compile(r"\b(?:data|user_metadata|app_metadata)\s*:\s*(?=\{)")
_CONSTANT = re.compile(r"\s*(?:[\"'`\d]|true\b|false\b|null\b|undefined\b)")
_PLAIN_VALUE = re.compile(r"\s*[\w.?!]{1,200}\s*(?:as\s|\|\||\?\?|[,;}\n)]|$)")
# ["buyer", "seller"].includes(role)
_ALLOWED = re.compile(r"([^\n;]{0,200})\.includes\(\s*(?:[\w?!]{1,80}\.){0,5}(\w{1,80})")
_DELETED = re.compile(r"\bdelete\s+(\w{1,80})\??\.(\w{1,80})")

_KEEPS_EXTRA = re.compile(
    r"\.(?:passthrough|loose|catchall)\(|\blooseObject\(|\bz\.(?:any|record)\("
)
_SCHEMA_FIELD = re.compile(r"(\w{1,80})\s*:\s*([^\n]{0,300})")


class _Checker:
    def __init__(self, access: Access, path: str) -> None:
        self.access = access
        self.path = path
        self.source: Source = parse(access.repo.files[path])
        self.found: dict[int, tuple[str, str]] = {}  # line -> (rule, message)

    def lets_role_through(self, schema: str) -> bool:
        """Does a zod schema accept a role? Unknown schemas get the benefit of the doubt."""
        place = find_declaration(self.access.repo, self.path, schema)
        if not place:
            return False
        file, piece = place
        code = parse(self.access.repo.files[file]).code[piece.start : piece.end]
        for field in _SCHEMA_FIELD.finditer(code):
            limited = re.search(r"enum\(|literal\(", field[2]) and "admin" not in field[2].lower()
            if _ROLE.match(field[1]) and not limited:
                return True
        return bool(_KEEPS_EXTRA.search(code))

    def report(self, position: int, rule: str, message: str) -> None:
        self.found.setdefault(self.source.line(position), (rule, message))

    def check_piece(self, piece: Piece) -> None:
        source, code = self.source, self.source.code
        users = [q for q in queries(source, piece.start, piece.end) if _USERS.search(q.table)]
        sign_ups = list(_SIGN_UP.finditer(source.bare, piece.start, piece.end))
        if not (sign_ups or any(q.stored for q in users)):
            return
        if self.access.level(self.path, piece.start, piece.end) is Level.ADMIN:
            return
        request = Request(source, piece.start, piece.end, self.lets_role_through)
        values = assignments(source, piece.start, piece.end)
        if source.is_client:  # there, a form's fields are kept in React state
            for target, at in values:
                if code.startswith(("useState", "React.useState"), at):
                    request.names.update(bound_names(target))
        # A role that was compared with a list, or removed, is no longer the visitor's choice.
        checked = {
            m[2] for m in _ALLOWED.finditer(code, piece.start, piece.end) if "admin" not in m[1]
        }
        without_role = {
            m[1] for m in _DELETED.finditer(code, piece.start, piece.end) if _ROLE.match(m[2])
        }
        without_role |= {
            name
            for target, _ in values
            if "..." in target and any(map(_ROLE.match, re.findall(r"\w+", target)))
            for name in bound_names(target)[-1:]
        }
        # `const updates = { role }; ...update(updates)`
        objects = {n: at for t, at in values if code[at : at + 1] == "{" for n in bound_names(t)}
        for query in users:
            for at in query.stored:
                name = _WORD.match(code, at)
                self.check_stored(objects.get(name[1], at), request, checked, without_role)
        constants = {n for t, at in values if _CONSTANT.match(code, at) for n in bound_names(t)}
        for match in sign_ups:
            name = _WORD.match(code, match.end() + 1)
            opener = objects.get(name[1], match.end())
            self.check_sign_up(opener, constants | checked, request)

    def check_stored(
        self, at: int, request: Request, checked: set[str], without_role: set[str]
    ) -> None:
        source, code = self.source, self.source.code
        while code[at : at + 1] in tuple(" \n\r\t["):
            at += 1
        whole = (
            "This copies everything in the request into a user record. A visitor can add fields "
            'that your form doesn\'t have, such as "role": "admin", and give themselves rights.'
        )
        if code[at : at + 1] != "{":
            name = re.match(r"\w*", code[at : at + 80])[0]
            if not source.is_client and name not in without_role and request.has(at):
                self.report(at, WHOLE, whole)
            return
        end = source.pairs.get(at, at)
        fields = [e for e in entries(source, at, end) if _ROLE.match(e[0])]
        for name, start, value in fields:
            if name not in checked and request.has(value):
                message = (
                    "The visitor's own request decides this role, so anyone can make themselves "
                    "an admin."
                )
                self.report(start, ROLE, message)
        for spread in _SPREAD.finditer(code, at, end):
            name = re.match(r"\w*", code[spread.end() : spread.end() + 80])[0]
            # { ...body, role: "user" } sets the role after the copy, so ours wins.
            replaced = any(start > spread.end() for _, start, _ in fields)
            if source.is_client or name in without_role or replaced:
                continue
            if request.has(spread.end()):
                self.report(spread.start(), WHOLE, whole)

    def check_sign_up(self, opener: int, harmless: set[str], request: Request) -> None:
        source, code = self.source, self.source.code
        for block in _METADATA.finditer(code, opener, source.pairs.get(opener, opener)):
            for name, start, value in entries(
                source, block.end(), source.pairs.get(block.end(), 0)
            ):
                if not _ROLE.match(name) or _CONSTANT.match(code, value):
                    continue
                last = re.findall(r"\w+", code[value : value + 100].split(",")[0].split("\n")[0])
                plain = _PLAIN_VALUE.match(code, value) or request.has(value)
                if plain and not harmless.intersection(last):
                    message = (
                        "The sign-up form decides this role. A visitor can change the form's "
                        "values, and also their own user_metadata later, so they can choose any "
                        "role."
                    )
                    self.report(start, METADATA, message)


def _finding(path: str, line: int, rule: str, message: str) -> Finding:
    guidance = (
        "Copy only the fields a user may change, by name: { name: body.name, bio: body.bio }. A "
        "zod schema without a role also works, but not with .passthrough(). Set the role on the "
        "server to a fixed value, and let only an existing admin change it. In Supabase, keep "
        "roles in a table that users can't write to, or in app_metadata, never in user_metadata."
    )
    return Finding(
        rule,
        path,
        line,
        message,
        guidance,
        Label.DETECT_ONLY,
        "CWE-915: Mass Assignment",
        "API3:2023 Broken Object Property Level Authorization",
    )


def check(repo: Repo) -> list[Finding]:
    access = Access(repo)
    findings = []
    for path in repo.files:
        if is_code(path) and not is_admin_path(path):  # threat 1 looks at /admin
            checker = _Checker(access, path)
            for piece in checker.source.pieces:
                checker.check_piece(piece)
            findings += [_finding(path, line, *what) for line, what in checker.found.items()]
    return findings
