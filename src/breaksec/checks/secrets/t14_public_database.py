"""Threat 14: a Supabase database that anyone on the internet can query.

A browser talks to Supabase directly, with a key that every visitor can see. The only
thing between a visitor and a table is row-level security (RLS): rules inside Postgres
that decide, for each row, who may read or change it.

_sql.py cuts SQL files into statements, _t14_replay.py follows what they do to each table,
and this file chooses which files to read and reports what is still open at the end.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from breaksec.checks.secrets._t14_replay import (
    SUPABASE_FOLDER,
    VISITORS,
    Database,
    Place,
    Policy,
    Table,
    is_migration,
)
from breaksec.models import Finding, Label, Repo

NO_RLS = "breaksec.t14.table-without-rls"
DISABLED = "breaksec.t14.rls-disabled"
OPEN_POLICY = "breaksec.t14.public-write-policy"
UNCLEAR = "breaksec.t14.rls-set-in-a-loop"
NOT_CHECKED = "breaksec.t14.sql-not-checked"
MAYBE_NOT_RUN = "breaksec.t14.rls-only-outside-migrations"

# Far above any real project. Reading this much takes a few seconds.
MAX_SQL_CHARS = 5_000_000

# Undo steps, and tests, which clean up after themselves.
_NOT_REPLAYED = re.compile(
    r"(^|/)(rollbacks?|down|undo|supabase/tests)/|(^|/|\.)(down|rollback|undo)\.sql$",
    re.IGNORECASE,
)
# Supabase makes the tables in these schemas itself, and protects them.
_BUILT_IN = {"auth", "storage", "extensions"}

# --- Part 1: which files, in which order ---------------------------------------------


def uses_supabase(repo: Repo) -> bool:
    """Plain Postgres behind a server doesn't need RLS, so there we stay quiet."""
    return any(
        "supabase" in path.split("/")[:-1]
        or (path.rsplit("/", 1)[-1] == "package.json" and '"@supabase/' in text)
        for path, text in repo.files.items()
    )


def _projects(paths: Iterable[str]) -> dict[str, list[str]]:
    """Group files by the folder that holds `supabase/`: a repo can have several apps."""
    paths = [
        p
        for p in paths
        if p.lower().endswith(".sql") and (SUPABASE_FOLDER in p or not _NOT_REPLAYED.search(p))
    ]
    # Only with migrations in it. In many apps lib/supabase/ just holds helper code.
    marker = "/supabase/migrations/"
    roots = {p[: ("/" + p).index(marker)] for p in paths if marker in "/" + p}
    projects: dict[str, list[str]] = {}
    # Other files come first. A schema.sql is usually the first version of the database,
    # and the migrations, which are what Supabase really runs, then have the last word.
    for path in sorted(paths, key=lambda p: (is_migration(p), p)):
        folders = path.split("/")[:-1]
        above = ("".join(f + "/" for f in folders[:n]) for n in range(len(folders), 0, -1))
        root = next((folder for folder in above if folder in roots), "")
        projects.setdefault(root, []).append(path)
    return projects


# --- Part 2: what to report ----------------------------------------------------------

_ENABLE = (
    "Row-level security (RLS) makes Postgres check, for every row, who may read or change "
    "it. Switch it on and say who may do what, for example: "
    "`alter table notes enable row level security; create policy own_rows on notes "
    "for all to authenticated using ((select auth.uid()) = user_id);`. "
    "RLS without any policy blocks every visitor, so add the policies in the same "
    "migration and test the app. "
)
_FILES_ONLY = (
    "BREAK only sees the SQL files, not the real database: check the tables and policies "
    "in the Supabase dashboard too."
)
_TIGHTEN = (
    "Replace the condition with a rule about the row, for example "
    "`{} ((select auth.uid()) = user_id)`. If only your server needs this, delete the "
    "policy: the secret (service_role) key skips row-level security anyway. "
)


def _finding(
    rule_id: str, place: Place, message: str, guidance: str, label: Label = Label.DETECT_ONLY
) -> Finding:
    # Postgres knows who is asking (the public key means "anon") but never checks whether
    # they are allowed to. That is missing authorization, not missing authentication.
    # OWASP lists CWE-862 under A01.
    cwe, owasp = "CWE-862: Missing Authorization", "A01:2025 Broken Access Control"
    return Finding(rule_id, place.path, place.line, message, guidance, label, cwe, owasp)


def _passes(words: list[str]) -> str:
    """Who gets through this condition: "everyone", "signed-in", or "" for a real rule."""
    text = " ".join(w for w in words if w not in ("(", ")", "select"))
    # A database dump writes the same condition with these extras.
    for extra in (" : : text", " as uid", " as role"):
        text = text.replace(extra, "")
    if text in ("true", "1 = 1"):
        return "everyone"
    if text in ("auth . uid is not null", "auth . role = 'authenticated"):
        return "signed-in"
    return ""


# From the widest to "it limits who can write"
_WIDTH = ("everyone", "signed-in", "")
# A condition with one of these may look at who is asking, or at rows that other rules guard.
_MAY_ASK = {"auth", "current_user", "session_user", "current_setting", "exists", "from", "case"}
# Before a "(", these words don't call a function that could ask who is asking.
_NOT_ASKING = set(
    "and or not in any all is between like ilike array row select length char_length lower upper "
    "trim btrim now coalesce nullif array_length cardinality greatest least abs round date_trunc "
    "extract to_char starts_with position substring split_part foldername filename extension "
    "jsonb_typeof concat replace varchar numeric interval".split()
)


def _writers(words: list[str], depth: int = 0) -> str:
    """Who can write through this condition: "everyone", "signed-in", or "" if it limits them.

    Each side of an "or" is a way in of its own, so the widest one counts. Of an "and" all
    sides must hold, so the narrowest one counts.
    """
    if depth > 12 or len(words) > 2_000:  # only in hostile files
        return ""
    words = _unbracket(words)
    for operator, pick in (("or", min), ("and", max)):
        parts = _cut(words, operator)
        if len(parts) > 1:
            return pick((_writers(part, depth + 1) for part in parts), key=_WIDTH.index)
    if whole := _passes(words):
        return whole
    text = " ".join(w for w in words if w not in ("(", ")", "select"))
    if text in ("auth . uid is null", "auth . role = 'anon"):
        return "everyone"
    if text in ("", "false", "null", "1 = 0") or _may_ask(words):
        return ""
    return "everyone"  # it is only about the row, such as `published`


def _lets_write(words: list[str], command: str) -> str:
    """Like _writers. But a new row has no owner yet: a form that anyone may send often checks
    only what is written, such as its length. So for "insert" the condition counts if it is
    simply open, or if it does ask about the writer and still has a way around that."""
    if command == "insert" and not (_passes(words) or _may_ask(words)):
        return ""
    return _writers(words)


def _may_ask(words: list[str]) -> bool:
    names = [word.removeprefix('"') for word in words]
    calls = (name for name, after in zip(names, names[1:], strict=False) if after == "(")
    return bool(_MAY_ASK & set(names)) or any(
        name.isidentifier() and name not in _NOT_ASKING for name in calls
    )


def _unbracket(words: list[str]) -> list[str]:
    """`((a or b))` -> `a or b`"""
    while words[:1] == ["("] and words[-1:] == [")"]:
        depth = 0
        for word in words[1:-1]:
            depth += (word == "(") - (word == ")")
            if depth < 0:  # `(a) or (b)`
                return words
        words = words[1:-1]
    return words


def _cut(words: list[str], operator: str) -> list[list[str]]:
    """Cut at each "or" (or "and") that is not inside brackets."""
    parts: list[list[str]] = [[]]
    depth = 0
    for word in words:
        depth += (word == "(") - (word == ")")
        if word == operator and depth == 0:
            parts.append([])
        else:
            parts[-1].append(word)
    return parts


# Forms that visitors fill in without an account
_FORM = re.compile(
    r"contact|feedback|inquir|enquir|newsletter|wait_?list|subscriber|leads?$|rsvp|requests?$"
)


def _policy_problem(policy: Policy) -> tuple[str, str]:
    """What is wrong with this policy, and which part to change. Empty if it looks fine."""
    clauses = policy.clauses
    if "restrictive" in clauses.get("as", []):
        return "", ""  # this kind can only take access away
    command = (clauses.get("for") or ["all"])[0]
    roles = {w.removeprefix('"') for w in clauses.get("to", ["public"])}
    everyone = bool(roles & {"public", "anon"})
    # `using` picks the existing rows, `with check` judges the new ones.
    using = clauses.get("using", []) if command in ("all", "update", "delete") else []
    check = clauses.get("with", [])[1:] if command in ("all", "insert") else []
    change, add = _writers(using), _lets_write(check, "insert")
    what = {"update": "change", "delete": "delete"}.get(command, "change or delete")
    # The whole condition is open, or only one way through it: then not every row is.
    rows = "every row" if _passes(using) else "rows without asking whose they are"
    if change == "everyone" and everyone:
        return (
            f"This policy lets anyone on the internet {what} {rows}. The public key it "
            "needs is in every visitor's browser."
        ), "using"
    if change and roles & {"public", "authenticated"}:
        others = ", including other people's" if rows == "every row" else ""
        return (
            f"This policy lets every signed-in user {what} {rows}{others}. Usually anyone "
            "can sign up."
        ), "using"
    if add == "everyone" and everyone:
        how = "with any content and as " if _passes(check) else "as "
        return (
            f"This policy lets anyone on the internet add rows, {how}"
            "many as they like. That can be intended, for example for a contact form."
        ), "with check"
    return "", ""


def _held_back(table: Table, policy: Policy, clause: str) -> bool:
    """Only one way through this condition is open, and a restrictive policy of the table
    limits the writer: then the two together may be fine."""
    words = policy.clauses.get("using" if clause == "using" else "with", [])
    if _passes(words if clause == "using" else words[1:]):
        return False
    command = (policy.clauses.get("for") or ["all"])[0]
    return any(
        "restrictive" in other.clauses.get("as", [])
        and (other.clauses.get("for") or ["all"])[0] in ("all", command)
        and other.clauses.get("using")
        and not _writers(other.clauses["using"])
        for other in table.policies.values()
    )


def _report(db: Database) -> Iterator[Finding]:
    loops = set()
    tables = [(schema, *item) for schema, named in db.schemas.items() for item in named.items()]
    for schema, name, table in tables:
        # Visitors also reach storage.objects, through Supabase's file storage.
        if schema in db.exposed | {"storage"}:
            for policy in table.policies.values():
                problem, clause = _policy_problem(policy)
                if clause == "with check" and _FORM.search(name) and schema != "storage":
                    continue
                if problem and _held_back(table, policy, clause):
                    continue
                if problem:
                    guidance = _TIGHTEN.format(clause) + _FILES_ONLY
                    yield _finding(OPEN_POLICY, policy.place, problem, guidance)
        if schema not in db.exposed - _BUILT_IN or table.blocked >= VISITORS:
            continue
        if table.disabled:
            yield _finding(
                DISABLED,
                table.disabled,
                "Row-level security is switched off for this table, so anyone with the "
                "public key, which is in every visitor's browser, can read and change it.",
                _ENABLE + _FILES_ONLY,
            )
        elif table.has_rls:
            if table.created and is_migration(table.created.path):
                if table.rls_file and not is_migration(table.rls_file):
                    yield _finding(
                        MAYBE_NOT_RUN,
                        table.created,
                        # Without the file's name: messages must not hold text from the repo.
                        "The migrations create this table without row-level security. Only a "
                        "SQL file outside the migrations switches it on, and Supabase doesn't "
                        "run that file by itself. If nobody ran it, anyone can read and change "
                        "this table.",
                        "Move that SQL into a new migration, so that it always runs. "
                        + _FILES_ONLY,
                        Label.MANUAL_CHECK,
                    )
        elif table.loop:
            loops.add(table.loop)
        elif table.created:
            yield _finding(
                NO_RLS,
                table.created,
                "This table never gets row-level security, so anyone with the public key, "
                "which is in every visitor's browser, can read and change it.",
                _ENABLE + _FILES_ONLY,
            )
    for place in loops:
        yield _finding(
            UNCLEAR,
            place,
            "This code switches on row-level security for a list of tables that only the "
            "real database knows, so BREAK can't tell whether every table is covered.",
            "Check in the Supabase dashboard that every table has RLS on. Writing one "
            "`alter table ... enable row level security` per table is easier to check.",
            Label.MANUAL_CHECK,
        )
    for place in db.undo_steps:
        yield _finding(
            NOT_CHECKED,
            place,
            "NOT CHECKED: this looks like undo steps. BREAK skipped them, but Supabase runs "
            "every file in supabase/migrations completely, including this part.",
            "If you use the Supabase CLI, move the undo steps out of supabase/migrations.",
            Label.MANUAL_CHECK,
        )
    for place in db.unclosed:
        yield _finding(
            NOT_CHECKED,
            place,
            "NOT CHECKED: a quote, comment or block of data here never ends, so BREAK could not "
            "read the rest of this SQL.",
            "Close the quote or comment and scan again.",
            Label.MANUAL_CHECK,
        )


def check(repo: Repo) -> list[Finding]:
    if not uses_supabase(repo):
        return []
    projects = _projects(repo.files)
    sql_files = [path for paths in projects.values() for path in paths]
    if sum(len(repo.files[path]) for path in sql_files) > MAX_SQL_CHARS:
        # Say that we skipped this, so that nobody takes silence for a clean result.
        return [
            _finding(
                NOT_CHECKED,
                Place(sql_files[0], 1),
                "NOT CHECKED: this repo has too much SQL for BREAK to read.",
                "Check in the Supabase dashboard that every table has row-level security.",
                Label.MANUAL_CHECK,
            )
        ]
    findings: list[Finding] = []
    for paths in projects.values():
        db = Database()
        for path in paths:
            if _NOT_REPLAYED.search(path):
                db.undo_steps.append(Place(path, 1))
            else:
                db.run_file(path, repo.files[path])
        findings += _report(db)
    return findings
