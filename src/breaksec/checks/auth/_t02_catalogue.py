"""Threat 2: which tables may everyone read anyway, although their name doesn't say so?

Names such as products or posts are known to be public. For other tables the app itself can tell:
1. a policy in the SQL files lets everyone read it: `for select using (true)`
2. a page or route shows the whole list, to people who are no admins: `select * from classes`
Then one row by its id is no secret either. Changing a row still needs a check.
"""

from __future__ import annotations

import re

from breaksec.checks.auth._app_kind import app_of, is_admin_file
from breaksec.checks.auth._policies import rules_for
from breaksec.checks.auth._routes import Routes
from breaksec.checks.auth._t01_access import Level
from breaksec.checks.auth._t01_code import Source, is_code, parse
from breaksec.checks.auth._t02_database import Query, queries
from breaksec.checks.auth._t02_sql import sql_queries

# Showing all of these to everyone would be a mistake, not a sign that they are public.
_PRIVATE = re.compile(
    r"(?i)order|invoice|booking|reservation|payment|purchase|cart|quote|subscr|user|profile"
    r"|account|customer|client|member|patient|student|employee|contact|lead|message|chat|note"
    r"|ticket|document|file|report|form|application|medical|diary|journal|address|session|token"
    r"|secret|key|invite|log|submission|grade|salar|contract|transaction|wallet|request|vote"
)
# A list of only somebody's rows, such as where user_id = ... or teamId: ...
_SOMEBODYS_ROWS = re.compile(
    r"(?i)(?:^|_)(?:id|uuid)$|[a-z]Id$|user|owner|author|customer|team|member|email|creator"
)
# findMany(), find({ ... }): not find(filter), where we can't see which rows it takes
_LISTS = re.compile(r"[\s\S]{0,200}?\.\s?(?:findMany|find)\(\s*[){]")
_SQL_END = re.compile(r"[\"'`]")

MAX_FILES = 500  # that name the table; only matters in hostile repos


class Catalogue:
    """Answers `has(table)` for one repo, and remembers the answers."""

    def __init__(self, routes: Routes) -> None:
        self.routes, self.repo = routes, routes.repo
        self._known: dict[tuple[str, str], bool] = {}

    def has(self, path: str, query: Query, skips_rls) -> bool:
        """May everyone read the table of this query, in the app of this file?"""
        app = app_of(self.repo, path)[0]
        key = app, query.table
        if key not in self._known:
            self._known[key] = not _PRIVATE.search(query.table) and (
                rules_for(self.repo, app).everyone_reads(query.table)
                or self._is_listed(app, query.table, skips_rls)
            )
        return self._known[key]

    def _is_listed(self, app: str, table: str, skips_rls) -> bool:
        files = [
            path
            for path, text in self.repo.files.items()
            if path.startswith(app) and table in text and is_code(path)
        ]
        for path in files[:MAX_FILES]:
            source = parse(self.repo.files[path])
            if source.is_client or is_admin_file(path, app_of(self.repo, path)[1]):
                continue
            for piece, handles in self.routes.pieces(path):
                span = piece.start, piece.end
                if table not in source.code[slice(*span)]:
                    continue
                found = queries(source, *span) + sql_queries(source, *span)
                lists = [q for q in found if q.table == table and _takes_all(source, q)]
                # With Supabase's public key, "all rows" can mean only the visitor's own ones.
                if not any(not q.supabase or skips_rls(self.repo, path, source) for q in lists):
                    continue
                # Every way to it must be for admins: one open mount shows the list to all.
                admin = self.routes.access.level(path, *span) is Level.ADMIN or (
                    bool(handles)
                    and all(
                        r.is_admin or r.for_staff or self.routes.guard_level(r) is Level.ADMIN
                        for r in handles
                    )
                )
                if not admin:
                    return True
        return False


def _takes_all(source: Source, query: Query) -> bool:
    """Does this query read the rows of everybody?"""
    if query.writes or any(_SOMEBODYS_ROWS.search(column) for column, _ in query.filters):
        return False
    if query.method == "select":
        quote = _SQL_END.search(source.code, query.start)
        end = source.bare.find(quote[0], quote.end()) if quote and not query.supabase else -1
        where = source.code[query.start : max(end, query.start)].lower().partition("where")[2]
        return not any(map(_SOMEBODYS_ROWS.search, re.findall(r"\w+", where)))
    return bool(_LISTS.match(source.code, query.start))
