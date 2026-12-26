"""Threat 14: the SQL splitter, and what the case folders do not show."""

import time
from pathlib import Path

import pytest

from breaksec.checks.secrets import t14_public_database as t14
from breaksec.models import Label, Repo

MIGRATIONS = "supabase/migrations/"


def split(sql):
    return [
        s if isinstance(s, t14.Unclosed) else " ".join(t.text for t in s)
        for s in t14.statements(sql)
    ]


def scan(*sql, **files):
    """Findings as "rule line" for these migrations, in this order."""
    named = {f"{MIGRATIONS}{i:03}.sql": text for i, text in enumerate(sql)}
    return [f"{f.rule_id.split('.')[2]} {f.line}" for f in t14.check(Repo(Path(), named | files))]


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("SELECT 1; select 2", ["select 1", "select 2"]),
        (";;", []),
        ("a -- b; c\n; d", ["a", "d"]),
        ("a /* ; /* ; */ ; */ b", ["a b"]),
        ("'it''s; ok' x", ["'it''s; ok x"]),
        (r"E'it\'s; ok' x", [r"'it\'s; ok x"]),
        (r"'back\'; x", ["'back\\", "x"]),
        ('"My; Table" x', ['"My; Table x']),
        ("$$ a; b $$ x", ["$ a; b  x"]),
        ("$f$ $$ ; $$ $f$ x", ["$ $$ ; $$  x"]),
        ("a$b$c; d", ["a$b$c", "d"]),
        ("\\connect it's\na", ["a"]),
        ("copy t from stdin;\nit's\tdata;\n\\.\nx;", ["copy t from stdin", "x"]),
        ("a; 'open", [t14.Unclosed(1)]),
        ("\n$$ open", [t14.Unclosed(2)]),
        ("/* /* */ open", [t14.Unclosed(1)]),
    ],
)
def test_split(sql, expected):
    result = split(sql)
    assert result[-len(expected) :] == expected if expected else result == []


def test_line_numbers():
    tokens = next(iter(t14.statements("/*\n*/ a '\r\n' b\n$$\n$$ c")))
    assert [t.line for t in tokens] == [2, 2, 3, 4, 5]


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("create table a as select 1 as x;", ["table-without-rls 1"]),
        ("create unlogged table a (x int);", ["table-without-rls 1"]),
        # A partition does not inherit RLS from its parent.
        (
            "create table a (x int) partition by list (x); alter table a enable row level "
            "security;\ncreate table a1 partition of a for values in (1);",
            ["table-without-rls 2"],
        ),
        ("create table a (x int); alter table a set schema private;", []),
        ("create table a (x int); alter table a force row level security", ["table-without-rls 1"]),
        ("create table auth.a (x int); create table storage.b (x int);", []),
        ("set search_path to app, public; create table a (x int);", []),
        ("create table a (x int); create table b (x int); drop table a, public.b;", []),
        ("alter table made_in_dashboard disable row level security;", ["rls-disabled 1"]),
        ("alter table a disable row level security; drop table a;", []),
        ("\ufeffcreate table a (x int);", ["table-without-rls 1"]),
        # Undo steps in the same file
        (
            "create table a (x int);\n-- migrate:down\ndrop table a;",
            ["table-without-rls 1"],
        ),
        ("create table a (x int);\n'open", ["table-without-rls 1", "sql-not-checked 2"]),
        ("create policy p on a for all to authenticated using (true);", ["public-write-policy 1"]),
        ("create policy p on a for insert to authenticated with check (true);", []),
        ("create policy p on a for all using (x) with check (true);", ["public-write-policy 1"]),
        ("create policy p on a using (true or (x for update));", []),
        ("create policy p on private.a using (true);", []),
        ("create policy p on a using (true); alter table a rename to b; drop policy p on b;", []),
        ("create policy p on a using (true); alter policy p on a rename to q;"
         " drop policy q on a;", []),
        ("create; create table; alter table; drop table; drop policy; create policy p on;"
         " do; set; set search_path; create table a.; alter table a rename to;", None),
    ],
)  # fmt: skip
def test_statements(sql, expected):
    found = scan(sql)
    assert expected is None or found == expected  # None: broken SQL, must only not crash


def test_plain_postgres_is_left_alone():
    sql = {"db/schema.sql": "create table a (x int);"}
    assert t14.check(Repo(Path(), sql)) == []
    package = {"package.json": '{"dependencies": {"@supabase/ssr": "1"}}'}
    assert len(t14.check(Repo(Path(), sql | package))) == 1


def test_scripts_outside_the_migrations():
    enable = "alter table a enable row level security;"
    create = "create table a (x int);"
    # RLS switched on in any file counts, and a second copy of the table is no news.
    assert scan(create, **{"rls.sql": enable, "schema.sql": create}) == []
    # But a reset script or an undo step proves nothing about the real database.
    assert scan(create, **{"supabase/reset.sql": "drop table a;"}) == ["table-without-rls 1"]
    assert scan(create, **{MIGRATIONS + "9.down.sql": "drop table a;"}) == ["table-without-rls 1"]


def test_two_projects_do_not_mix():
    create, enable = "create table a (x int);", "alter table a enable row level security;"
    files = {
        "apps/one/supabase/migrations/1.sql": create,
        "apps/two/supabase/migrations/1.sql": create + enable,
    }
    assert [f.path for f in t14.check(Repo(Path(), files))] == [
        "apps/one/supabase/migrations/1.sql"
    ]


def test_too_much_sql_is_reported():
    files = {f"{MIGRATIONS}{i}.sql": " " * 199_000 for i in range(30)}
    (finding,) = t14.check(Repo(Path(), files))
    assert finding.rule_id == t14.NOT_CHECKED and finding.label is Label.MANUAL_CHECK


HOSTILE = [
    ";", "(", "'", "''", '"', "$", "$$", "$a", "$a$", "/*", "*/", "/*/", "\\", "e'\\", "\n", "--\n",
    "a.", "create ", "create table a;", "create table a.", "drop table a,", "enable row level ",
    "alter table a disable row level security;", "create policy p on a ", "using (", "do $$ begin ",
    "do $$execute 'enable row level security' pg_class$$;create table a(x int);", "-- \t",
]  # fmt: skip


@pytest.mark.parametrize("piece", HOSTILE)
def test_hostile_file_is_read_in_linear_time(piece):
    start = time.perf_counter()
    scan("create policy p on a using (" + piece * (199_000 // len(piece)))
    scan(piece * (199_000 // len(piece)))
    assert time.perf_counter() - start < 5  # takes well under a second


def test_many_tables_and_loops():
    loop = "do $$begin execute 'enable row level security' from pg_class; end$$;"
    files = [
        "".join(f"create table t{f}_{i}(x int);{loop}" for i in range(1900)) for f in range(20)
    ]
    start = time.perf_counter()
    scan(*files)
    assert time.perf_counter() - start < 30  # takes a few seconds
