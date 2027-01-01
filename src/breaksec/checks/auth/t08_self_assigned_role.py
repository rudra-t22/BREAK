"""Threat 8: a visitor makes themselves an admin by adding a field to a request.

1. The whole request goes into a user table: `update({ ...body })`, `data: body`.
2. The role itself comes from the request: `role: body.role`, `updates.role = body.role`.
3. A sign-up form chooses the role in Supabase's user metadata.
4. Server code passes a role from the request to Supabase's or Clerk's user administration.
5. The database itself allows it: see _t08_sql.py.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import partial
from itertools import chain

from breaksec.checks.auth._app_kind import app_of, is_admin_file, runs_in_browser
from breaksec.checks.auth._firestore import calls, firestore_rules
from breaksec.checks.auth._policies import Rules, Who, rules_for
from breaksec.checks.auth._routes import Route, Routes, helper_calls, routes_of
from breaksec.checks.auth._t01_access import Access, Level
from breaksec.checks.auth._t01_code import bound_names, find_declaration, is_code, parse
from breaksec.checks.auth._t01_request import Request
from breaksec.checks.auth._t02_database import entries, queries
from breaksec.checks.auth._t02_sql import sql_queries
from breaksec.checks.auth._t08_sql import USERS as _USERS
from breaksec.checks.auth._t08_sql import copied_role, own_role
from breaksec.checks.secrets.t14_public_database import uses_supabase
from breaksec.models import Finding, Label, Repo

_ROLE = re.compile(
    r"(?i)^(?:(?:user|account|member)_?)?(?:roles?|role_?id|permissions?|access_?level)$"
    r"|^(?:is_?)?(?:super_?)?(?:admin|superuser|staff|moderator)$"
)
_ROLE_IN_SQL = re.compile(
    r"(?i)\b(?:is_?)?(?:\w{1,20}_)?(?:roles?|admin|staff|moderator|superuser)\b"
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
# Hono: app.put("/", zValidator("json", Schema), (c) => ... c.req.valid("json"))
_HONO_SCHEMA = re.compile(r"Validator\(\s*[\"'](\w{1,20})[\"']\s*,\s*(z\.|\w{1,80})")
_HONO_INPUT = re.compile(r"\.req\.valid\(\s*[\"'](\w{1,20})[\"']")
# user.user_metadata.role, const { role } = user.user_metadata
_READS_METADATA = re.compile(
    r"user_metadata[?!]?\.?\[?[\"']?role|\brole\b[^;{}\n]{0,40}\}\s*=\s*[^;\n]{0,80}user_metadata"
)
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
# One line can hold several fields: z.object({ name: z.string(), role: z.string() })
_SCHEMA_FIELD = re.compile(r"(\w{1,80})\s*:\s*(?=([^\n]{0,300}))")
_FIXED_CHOICE = re.compile(r"(?:enum|literal)(?=\()")
# Nobody but an admin has one of these. So no field may offer them, whatever its name is.
_ADMIN_CHOICE = re.compile(r"(?i)[\"'](?:(?:super_?)?admin\w*|super_?user|staff|moderator)[\"']")
_TEXT_OR_BRACKET = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|[()\[\]{},]")

# drizzle-zod: createInsertSchema(users) accepts every column of the table
_FROM_TABLE = re.compile(r"\bcreate(?:Insert|Update)Schema\(\s*(\w{1,80})|=\s?(\w{1,80})\s*(?=\.)")
_COLUMN = re.compile(r"(\w{1,80})\s?:\s?\w{1,40}\(")  # role: text("role")
_PICKS = re.compile(r"\.(pick|omit)\(\s*\{([^{}]{0,2000})\}")

_MESSAGES = {
    "request-copied-into-user": (
        "This copies everything in the request into a user record. A visitor can add fields that "
        'your form doesn\'t have, such as "role": "admin", and give themselves rights.'
    ),
    "role-from-request": (
        "The visitor's own request decides this role, so anyone can make themselves an admin."
    ),
    "role-set-in-browser": (
        "This browser code writes a role to the database. A visitor can change that request, and "
        "BREAK found no policy, trigger or column grant that stops them from choosing admin."
    ),
    "role-in-user-metadata": (
        "The sign-up form decides this role. A visitor can change the form's values, and also "
        "their own user_metadata later, so they can choose any role."
    ),
    "role-copied-by-trigger": (
        "This trigger copies the role from the sign-up data into the database. Anyone can send "
        "any sign-up data to Supabase, also if your form has no field for a role, so they can "
        "choose it themselves."
    ),
    "own-role-policy": (
        "This policy lets people update their own row, and the same row holds their role. The "
        "public key is enough to send such an update, so they can give themselves another role."
    ),
}
# What may make a finding a false alarm. It stays, but as "please check".
_FIXED_ROLES = (
    " BREAK saw that your database seems to choose between a few fixed roles. This is fine if none "
    "of them gives special rights and no other value gets through."
)
_HAS_SCHEMA = (
    " BREAK saw a schema in front of this code. This is fine if it lists the fields by name, and "
    "no field is a role or gives other rights."
)
_GUIDANCE = (
    "Copy only the fields a user may change, by name: { name: body.name, bio: body.bio }. A "
    "zod schema without a role also works, but not with .passthrough(). Set the role on the "
    "server to a fixed value, and let only an existing admin change it. In Supabase, keep "
    "roles in a table that users can't write to, or in app_metadata, never in user_metadata."
)


def _table_roles(repo: Repo, path: str, schema: str, depth: int = 0) -> set[str] | None:
    """The role columns that a schema made from a Drizzle table accepts. None: not such a schema."""
    place = find_declaration(repo, path, schema)
    if not place or depth > 4:
        return None
    code = parse(repo.files[place[0]]).code[place[1].start : place[1].end]
    if "Table(" in code:
        return {name for name in _COLUMN.findall(code) if _ROLE.match(name)}
    made = _FROM_TABLE.search(code)
    roles = _table_roles(repo, place[0], made[1] or made[2], depth + 1) if made else None
    if roles is None:
        return None
    for change in _PICKS.finditer(code):
        named = set(re.findall(r"\w+", change[2]))
        roles = roles & named if change[1] == "pick" else roles - named
    return roles


def _up_to_comma(code: str, start: int) -> str:
    """One field of a schema, or one value: up to the comma or bracket that ends it. The commas in
    its own brackets don't count, such as in z.enum(["buyer", "seller"])."""
    depth, limit = 0, start + 300
    for match in _TEXT_OR_BRACKET.finditer(code, start, limit):
        if match[0] in tuple("([{"):
            depth += 1
        elif depth and match[0] in tuple(")]}"):
            depth -= 1
        elif not depth and match[0] in tuple(")]},"):
            return code[start : match.start()]
    return code[start:limit]


def _schema_keeps_role(repo: Repo, path: str, schema: str) -> bool:
    """Does a zod schema accept a role? Unknown schemas get the benefit of the doubt."""
    roles = _table_roles(repo, path, schema)
    if roles is not None:
        return bool(roles)
    place = find_declaration(repo, path, schema)
    if place:
        file, piece = place
        code = parse(repo.files[file]).code[piece.start : piece.end]
    elif schema.startswith("z.") and "(" in schema:  # written right there, in TanStack Start
        code = schema
    else:
        return False
    for name, line, start in ((m[1], m[2], m.end()) for m in _SCHEMA_FIELD.finditer(code)):
        if _ROLE.match(name):
            value = _up_to_comma(code, start)
            limited = _FIXED_CHOICE.search(value.partition("\n")[0])
            # "admin" counts in the whole line: better one question too many than a missed role
            if not limited or _ADMIN_VALUE.search(value) or "admin" in line.lower():
                return True
    for choice in _FIXED_CHOICE.finditer(code):
        if _ADMIN_CHOICE.search(_up_to_comma(code, choice.end())):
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


def _stored_by_helpers(repo: Repo, path: str, start: int, end: int) -> list[int]:
    """The values in `storage.createUser(data)` that the helper saves whole as a user."""
    stored = []
    for call in helper_calls(repo, path, start, end):
        source, piece = parse(repo.files[call.path]), call.piece
        for query in queries(source, piece.start, piece.end):
            for at in query.stored if _USERS.search(query.table) else ():
                name = _FIRST_WORD.match(source.code, at)[1]
                opener = source.code.find("{", at, at + 100)
                if not name and opener >= 0:  # values({ ...data, createdAt: now })
                    request = Request(source, piece.start, piece.end, given=call.arguments)
                    copied = [at for at, bug in _check_object(request, opener, set())]
                    spreads = (_SPREAD.match(source.code, at) for at in copied)
                    names = [_FIRST_WORD.match(source.code, s.end())[1] for s in spreads if s]
                    name = names[0] if names else ""
                if name in call.arguments:
                    stored.append(call.arguments[name][0])
    return stored


def _check_piece(
    access: Access, path: str, start: int, end: int, is_route: bool = False
) -> Iterator[tuple[int, str]]:
    """(position, kind of mistake) for each mistake in one function."""
    source = parse(access.repo.files[path])
    code = source.code
    users = [query for query in queries(source, start, end) if _USERS.search(query.table)]
    stored = [at for query in users for at in query.stored]
    sign_ups = [match.end() + 1 for match in _SIGN_UP.finditer(source.bare, start, end)]
    updates = [match.end() + 1 for match in _ADMIN_UPDATE.finditer(source.bare, start, end)]
    in_sql = []
    if is_route:
        stored += _stored_by_helpers(access.repo, path, start, end)
    names_role = not source.is_client and _ROLE_IN_SQL.search(code, start, end)
    for query in sql_queries(source, start, end) if names_role else ():
        if _USERS.search(query.table):
            in_sql += [at for column, at in query.sets if _ROLE.match(column)]
    if (
        not (stored or sign_ups or updates or in_sql)
        or access.level(path, start, end) is Level.ADMIN
    ):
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
    for at in in_sql:  # update users set role = $1
        word = _PLAIN_VALUE.match(code, at)
        if request.has(at) and not (word and word[1] in harmless):
            yield at, "role-from-request"
        elif copied := _merged(request, at):
            yield copied, "request-copied-into-user"
    for position in updates:  # position - 1 is the call's "("
        for block in _METADATA.finditer(code, position, source.pairs.get(position - 1, position)):
            yield from _check_object(request, block.end(), harmless)
    for match in _SET_LATER.finditer(code, start, end):
        if match[1] in names and _ROLE.match(match[2]) and request.has(match.end()):
            yield match.start(), "role-from-request"


def _picks_fixed_role(repo: Repo, rules: Rules) -> bool:
    """Does a trigger choose between fixed roles? That is no help if the app itself looks at
    user_metadata.role, which people can change after they signed up."""
    return rules.picks_fixed_role() and not any(
        _READS_METADATA.search(text) for path, text in repo.files.items() if is_code(path)
    )


def _has_schema(repo: Repo, path: str, start: int, end: int) -> bool:
    """Does a schema run before this Hono handler, and BREAK sees no role in it?"""
    source = parse(repo.files[path])
    used = {match[1] for match in _HONO_INPUT.finditer(source.code, start, end)}
    before = _HONO_SCHEMA.finditer(source.code, max(start - 2_000, 0), end) if used else ()
    last = next((m for m in reversed(list(before)) if m[1] in used), None)
    if not last:
        return False
    closer = source.pairs.get(source.bare.find("(", last.start()), last.end())
    schema = source.code[last.start(2) : closer] if last[2] == "z." else last[2]
    return not _schema_keeps_role(repo, path, schema)


def _seen(repo: Repo, folder: str, bug: str, place: tuple[str, int, int]) -> str:
    """One more sentence, if BREAK saw something in this function that may make the bug harmless."""
    if bug == "role-in-user-metadata" and _picks_fixed_role(repo, rules_for(repo, folder)):
        return _FIXED_ROLES
    if bug == "request-copied-into-user" and _has_schema(repo, *place):
        return _HAS_SCHEMA
    return ""


def _check_browser(
    repo: Repo, rules: Rules, path: str, start: int, end: int
) -> Iterator[tuple[int, str, Label]]:
    """The visitor controls everything in the browser, so only the database can refuse a role."""
    source = parse(repo.files[path])
    code = source.code
    values = Request(source, start, end).values
    for query in queries(source, start, end):
        if not (query.supabase and query.stored and _USERS.search(query.table)):
            continue
        who = rules.who(query.table, query.method)
        if who is Who.ADMIN or rules.protects_role(query.table):
            continue
        for at in query.stored:
            word = _FIRST_WORD.match(code, at)
            value = values.get(word[1], 0)  # const updates = { role }; ...update(updates)
            opener = value if code[value : value + 1] == "{" else word.start(1)
            if code[opener : opener + 1] != "{":
                continue
            for name, role, chosen in entries(source, opener):
                fixed = _CONSTANT.match(code, chosen)
                if not _ROLE.match(name) or (who is Who.UNKNOWN and fixed):
                    continue
                if who is Who.UNKNOWN and is_admin_file(path, app_of(repo, path)[1]):
                    continue  # threat 1 already says that the policies are missing
                certain = who in (Who.OWNER, Who.OPEN)
                label = Label.DETECT_ONLY if certain else Label.MANUAL_CHECK
                yield role, "role-set-in-browser", label
    database = rules.sign_up_role()
    for call in _SIGN_UP.finditer(source.bare, start, end) if database != "ignored" else ():
        label = Label.DETECT_ONLY if database == "copied" else Label.MANUAL_CHECK
        for block in _METADATA.finditer(code, call.end(), source.pairs.get(call.end(), call.end())):
            request = Request(source, start, end)
            harmless = _harmless(request, start, end)
            for position, kind in _check_object(request, block.end(), harmless, sign_up=True):
                yield position, kind, label


def _check_firestore(repo: Repo, path: str, start: int, end: int) -> Iterator[tuple]:
    """setDoc(doc(db, "users", uid), { role: form.role }): firestore.rules have to refuse it."""
    source = parse(repo.files[path])
    writes = [c for c in calls(source, start, end) if c.data and _USERS.search(c.table)]
    request = Request(source, start, end) if writes else None
    for call in writes:
        who = firestore_rules(repo, app_of(repo, path)[0]).who(call)
        # The rules file has its own finding for a role that is fixed in the code.
        if call.in_chain or call.command == "delete" or who in (Who.ADMIN, Who.RULE):
            continue
        if source.code[call.data] == "{":
            harmless = _harmless(request, start, end)
            label = Label.MANUAL_CHECK if who is Who.UNKNOWN else Label.DETECT_ONLY
            for name, role, value in entries(source, call.data):
                plain = _PLAIN_VALUE.match(source.code, value)
                fixed = _CONSTANT.match(source.code, value) or (plain and plain[1] in harmless)
                if _ROLE.match(name) and plain and not fixed:
                    yield role, "role-set-in-browser", label


def _merged(request: Request, at: int) -> int:
    """`next.role` after `const next = { ...user, ...body }`: where the request is copied in."""
    code = request.source.code
    name = _FIRST_WORD.match(code, at)[1]
    value = request.values.get(name, 0)
    if request.has(at) or code[value : value + 1] != "{":
        return 0
    copied = _check_object(request, value, set())
    return next((spot for spot, bug in copied if bug == "request-copied-into-user"), 0)


def _check_sql(repo: Repo, folder: str, rules: Rules, bugs: set[str]) -> Iterator[Finding]:
    """What the SQL files allow, unless a finding in the code already says it."""
    files = list(rules.files)
    if "role-in-user-metadata" not in bugs:
        for place, certain in copied_role(files, rules):
            label = Label.DETECT_ONLY if certain else Label.MANUAL_CHECK
            seen = _FIXED_ROLES if _picks_fixed_role(repo, rules) else ""
            yield _finding(place.path, place.line, "role-copied-by-trigger", label, seen)
    if "role-set-in-browser" not in bugs:
        code = (t for p, t in repo.files.items() if is_code(p) and p.startswith(folder))
        for place in own_role(files, rules, code):
            yield _finding(place.path, place.line, "own-role-policy", Label.DETECT_ONLY)


def _is_guarded(routes: Routes, handles: tuple[Route, ...]) -> bool:
    """Is this handler only for admins, or below /admin, where threat 1 looks?"""
    return all(r.is_admin or routes.guard_level(r) is Level.ADMIN for r in handles)


def check(repo: Repo) -> list[Finding]:
    routes = routes_of(repo)
    access = routes.access
    findings = {}
    rules: dict[str, Rules] = {}  # app folder -> what its database allows
    known: dict[str, set[str]] = {}  # app folder -> the kinds of mistakes in its code
    for path in filter(is_code, repo.files):
        folder, kind = app_of(repo, path)
        source = parse(repo.files[path])
        known.setdefault(folder, set())
        for piece, handles in routes.pieces(path):
            place = path, piece.start, piece.end
            if handles:
                if _is_guarded(routes, handles):
                    continue
                bugs = _check_piece(access, *place, is_route=True)
                found = ((*bug, Label.DETECT_ONLY) for bug in bugs)
            elif runs_in_browser(kind, path, source.bare[piece.start : piece.end]):
                if folder not in rules:
                    rules[folder] = rules_for(repo, folder)
                found = _check_browser(repo, rules[folder], *place)
            elif is_admin_file(path, kind):  # threat 1 looks at /admin
                continue
            else:
                found = ((*bug, Label.DETECT_ONLY) for bug in _check_piece(access, *place))
            in_browser = source.is_client or runs_in_browser(
                kind, path, source.bare[piece.start : piece.end]
            )
            if in_browser and "firebase" in repo.files[path]:
                found = chain(found, _check_firestore(repo, *place))
            seen: dict[str, str] = {}
            for position, bug, label in found:
                line = source.line(position)
                near = source.code[max(position - 200, 0) : position]
                if bug not in seen:  # once per function: a hostile one can have thousands of bugs
                    seen[bug] = _seen(repo, folder, bug, place)
                sentence = "" if "app_metadata" in near else seen[bug]
                findings[path, line] = _finding(path, line, bug, label, sentence)
                known[folder].add(bug)
    if uses_supabase(repo):
        for folder, bugs in (known or {"": set()}).items():
            for finding in _check_sql(repo, folder, rules_for(repo, folder), bugs):
                findings[finding.path, finding.line] = finding
    return list(findings.values())


def _finding(path: str, line: int, bug: str, label: Label, seen: str = "") -> Finding:
    label, message = Label.MANUAL_CHECK if seen else label, _MESSAGES[bug] + seen
    cwe = "CWE-915: Mass Assignment"
    owasp = "API3:2023 Broken Object Property Level Authorization"
    rule = f"breaksec.t08.{bug}"
    return Finding(rule, path, line, message, _GUIDANCE, label, cwe, owasp)
