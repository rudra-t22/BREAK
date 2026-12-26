"""Threat 2: changing the id in a request shows or changes somebody else's data (IDOR).

Reports a database call that picks a row by an id from the request, in a function where
nothing connects that row to the signed-in user. Who may see what is a business rule that
code can't tell us, so this is a hint for a person ("manual-check").

Quiet on purpose: public tables such as products, browser code (there only the database's
own rules can help), webhooks (threat 6), and everything below /admin (threat 1).
"""

from __future__ import annotations

import re

from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import Piece, Source, imported_file, is_code, parse
from breaksec.checks.auth._t01_request import Request
from breaksec.checks.auth._t02_database import Query, queries
from breaksec.checks.auth.t01_admin import is_admin_path
from breaksec.models import Finding, Label, Repo

_ID = re.compile(r"(?:^|_)(?:id|uuid)$|[a-z]Id$")
# Hard to guess, or not an id of a private object.
_NOT_AN_ID = re.compile(r"(?i)share|public|session|token|slug|stripe|external|checkout|categor")
_OWNER = re.compile(
    r"(?i)^(?:\w*_)?(?:user|owner|author|customer|org|organi[sz]ation|team|tenant|workspace|member"
    r"|account|profile|creator|created_?by|seller|buyer|client|company)"
)
# Anyone may read these. Changing them still needs an owner.
_PUBLIC = re.compile(
    r"(?i)(?:^|_)(?:blog|post|article|product|item|variant|categor|tag|comment|review|rating|page"
    r"|event|course|lesson|recipe|movie|book|listing|propert|faq|plan|pric|menu|store|shop|venue"
    r"|restaurant|service|image|photo|video|song|album|game|quiz|question|answer|job|countr|cit"
    r"|template|feature|testimonial|setting|public)\w{0,6}$"
)
# assertOwner(order, user), canEdit(...), a webhook with a checked signature
_HELPER = re.compile(
    r"\b\w{0,40}(?:[oO]wner|[oO]wns|[oO]wned|[aA]ccess|[aA]uthoriz|[pP]ermission|[bB]elongs)\w{0,40}\s?\("
    r"|\bcan[A-Z]\w{0,40}\s?\(|\bconstructEvent(?:Async)?\("
)
# order.userId !== user.id
_COMPARISON = re.compile(r"(?<![\w.?!$])([\w.?!$]{1,100})\s*[!=]==?\s*([A-Za-z_$][\w.?!$]{0,100})")
_ROOT = re.compile(r"\w*")
_VISITOR = re.compile(r"(?i)user|session|auth|\bme\b|profile|viewer|account|member|customer")
_SKIPS_RLS = re.compile(r"(?i)service_?(?:role|key)|supabase_?admin|admin_?client|SUPABASE_SECRET")
_CLIENT = re.compile(r"[\s(]*(?:await\s+)?(\w{1,80})")
_POLICY = re.compile(r"(?is)\bcreate\s+policy\b.{0,300}?\son\s+(?:\"?public\"?\.)?\"?(\w+)")


def _tied_to_visitor(source: Source, piece: Piece, request: Request, calls: list[Query]) -> bool:
    """Is any row in this function connected to a person who is not named by the request?"""
    if _HELPER.search(source.bare, piece.start, piece.end):
        return True
    for query in calls:
        for column, value in query.filters:
            if _OWNER.match(column) and not request.has(value):
                return True
    for match in _COMPARISON.finditer(source.code, piece.start, piece.end):
        sides = [match[1], match[2]]
        ours = [side for side in sides if _ROOT.match(side)[0] not in request.names]
        if len(ours) == 1 and _VISITOR.search(_ROOT.match(ours[0])[0]):
            return True  # params.id !== session.user.id
        fields = [side.rsplit(".", 1)[-1] for side in ours if "." in side]
        if len(ours) == 2 and any(map(_OWNER.match, fields)) and any(map(_VISITOR.search, ours)):
            return True  # order.userId !== user.id
    return False


def _tables_with_policies(repo: Repo) -> set[str]:
    """Tables with a database rule about the signed-in user, in the repo's SQL files."""
    tables = set()
    for path, text in repo.files.items():
        if path.lower().endswith(".sql"):
            for statement in text.split(";"):
                policy = _POLICY.search(statement)
                if policy and "auth.uid()" in statement.lower():
                    tables.add(policy[1].lower())
    return tables


def _secret_clients(repo: Repo, path: str, source: Source) -> set[str]:
    """Imported names from files that use Supabase's secret key, which ignores RLS."""
    names = set()
    for name, (_, origin) in source.imports.items():
        file = imported_file(repo, path, origin)
        if file and _SKIPS_RLS.search(parse(repo.files[file]).code):
            names.add(name)
    return names


def _finding(path: str, line: int, writes: bool, supabase: bool, skips_rls: bool) -> Finding:
    verb = "changes or deletes" if writes else "loads"
    message = (
        f"This {verb} an object by an id from the request, and BREAK saw nothing that checks "
        "whose object it is. If ids can be guessed or leak, one user could reach another's data."
    )
    if supabase and skips_rls:
        message += " This file uses a Supabase key that ignores row-level security."
    elif supabase:
        message += " Row-level security in Supabase may already prevent this."
    guidance = (
        "Check who may use this object. If it belongs to a user, take the user from the session "
        "(never from the request) and add them to the query, such as "
        '.eq("user_id", user.id) or where: { id, userId: user.id }. With Supabase, also check '
        "that the table has a row-level security policy that uses auth.uid(). You can ignore "
        "this if everyone may see or change the object."
    )
    return Finding(
        "breaksec.t02.object-by-request-id",
        path,
        line,
        message,
        guidance,
        Label.MANUAL_CHECK,
        "CWE-639: Authorization Bypass Through User-Controlled Key",
        "API1:2023 Broken Object Level Authorization",
    )


def _check_file(access: Access, path: str, protected: set[str]) -> list[Finding]:
    repo = access.repo
    source = parse(repo.files[path])
    secret_here = bool(_SKIPS_RLS.search(source.code))
    findings = []
    for piece in source.pieces if not source.is_client else ():
        calls = queries(source, piece.start, piece.end)
        if not calls:
            continue
        request = Request(source, piece.start, piece.end)
        risky = []
        for query in calls:
            ids = [
                request.has(value)
                for column, value in query.filters
                if _ID.search(column) and not _NOT_AN_ID.search(column)
            ]
            # { id: itemId, cartId: cart.id } only finds items in the visitor's own cart.
            by_id = bool(ids) and all(ids)
            if by_id and (query.writes or not _PUBLIC.search(query.table)):
                risky.append(query)
        if not risky or _tied_to_visitor(source, piece, request, calls):
            continue
        if access.level(path, piece.start, piece.end) is Level.ADMIN:
            continue
        secret_clients = _secret_clients(repo, path, source)
        for query in risky:
            supabase = ".from(" in source.code[query.start : query.start + 300]
            client = _CLIENT.match(source.code, query.start)
            skips_rls = supabase and (secret_here or bool(client) and client[1] in secret_clients)
            if supabase and not skips_rls and query.table.lower() in protected:
                continue  # the database itself checks the owner
            line = source.line(query.start)
            findings.append(_finding(path, line, query.writes, supabase, skips_rls))
    return findings


def check(repo: Repo) -> list[Finding]:
    access = Access(repo)
    protected = _tables_with_policies(repo)
    findings = []
    for path in repo.files:
        # A webhook is called by another company's server, so there is no signed-in visitor.
        if is_code(path) and not is_admin_path(path) and "webhook" not in path.lower():
            findings += _check_file(access, path, protected)
    return findings
