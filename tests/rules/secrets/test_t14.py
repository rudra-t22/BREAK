"""Threat 14: the SQL splitter, and what the case folders do not show."""

import time
from pathlib import Path

import pytest

from breaksec.checks.secrets import t14_public_database as t14
from breaksec.checks.secrets._sql import Unclosed, statements
from breaksec.models import Label, Repo

MIGRATIONS = "supabase/migrations/"


def split(sql):
    return [s if isinstance(s, Unclosed) else " ".join(t.text for t in s) for s in statements(sql)]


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
        ("a; 'open", [Unclosed(1)]),
        ("\n$$ open", [Unclosed(2)]),
        ("/* /* */ open", [Unclosed(1)]),
    ],
)
def test_split(sql, expected):
    result = split(sql)
    assert result[-len(expected) :] == expected if expected else result == []


def test_line_numbers():
    tokens = next(iter(statements("/*\n*/ a '\r\n' b\n$$\n$$ c")))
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
            ["table-without-rls 1", "sql-not-checked 2"],
        ),
        ("create table a (x int);\n'open", ["table-without-rls 1", "sql-not-checked 2"]),
        ("create policy p on a for all to authenticated using (true);", ["public-write-policy 1"]),
        ("create policy p on a for insert to authenticated with check (true);", []),
        ("create policy p on a for all using (x) with check (true);", ["public-write-policy 1"]),
        # The "for select" in the brackets is not the policy's command, so writing is judged.
        ("create policy p on a using (true or (x for select));", ["public-write-policy 1"]),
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


OPEN = "create table a (x int);\n"
ON = "alter table a enable row level security;"


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        (f"{OPEN}begin; {ON} rollback;", ["table-without-rls 1"]),
        (f"{OPEN}start transaction; {ON} rollback;", ["table-without-rls 1"]),
        (f"{OPEN}do $$ begin if false then {ON} end if; end $$;", ["table-without-rls 1"]),
        (f"begin; {OPEN}rollback;", []),  # this table never exists
        (f"{OPEN}begin; {ON} commit;", []),
        (f"{OPEN}begin; {ON} rollback to savepoint s; commit;", []),
        (f"{OPEN}begin; {ON} commit; rollback;", []),
        (f"{OPEN}do $$ begin if false then select 1; end if; {ON} end $$;", []),
        (f"{OPEN}do $$ begin if not done then {ON} end if; end $$;", []),
    ],
)
def test_sql_without_effect_is_no_protection(sql, expected):
    assert scan(sql) == expected


def test_plain_postgres_is_left_alone():
    sql = {"db/schema.sql": "create table a (x int);"}
    assert t14.check(Repo(Path(), sql)) == []
    package = {"package.json": '{"dependencies": {"@supabase/ssr": "1"}}'}
    assert len(t14.check(Repo(Path(), sql | package))) == 1


def test_scripts_outside_the_migrations():
    enable = "alter table a enable row level security;"
    create = "create table a (x int);"
    assert scan("", **{"rls.sql": enable, "schema.sql": create}) == []
    # A reset script or an undo step proves nothing about the real database.
    assert scan(create, **{"supabase/reset.sql": "drop table a;"}) == ["table-without-rls 1"]
    for undo in ("supabase/rollbacks/9_a.sql", "db/down/9.sql"):
        assert scan(create, **{undo: "drop table a;"}) == ["table-without-rls 1"]
    # In this folder Supabase would run it, so BREAK also says that it was skipped.
    found = scan(create, **{MIGRATIONS + "9.down.sql": "drop table a;"})
    assert sorted(found) == ["sql-not-checked 1", "table-without-rls 1"]


CREATE = "create table a (x int);"
ENABLE = "alter table a enable row level security;"
DISABLE = "alter table a disable row level security;"
OPEN = "create policy p on a using (true);"


@pytest.mark.parametrize(
    ("migration", "files", "expected"),
    [
        # Nobody knows whether this file was run, so say so instead of staying silent.
        (CREATE, {"policies.sql": ENABLE}, ["rls-only-outside-migrations 1"]),
        (CREATE + ENABLE, {"policies.sql": ENABLE}, []),
        (CREATE + ENABLE, {"policies.sql": OPEN}, ["public-write-policy 1"]),
        # The migrations make the table, so an old or newer copy says nothing about it.
        (CREATE, {"schema.sql": CREATE + ENABLE}, ["table-without-rls 1"]),
        (CREATE + ENABLE, {"schema.sql": CREATE + DISABLE + OPEN}, []),
        # Merely mentioning a table does not hide what schema.sql says about it.
        ("alter table a add y int;", {"schema.sql": CREATE}, ["table-without-rls 1"]),
        (ENABLE, {"schema.sql": CREATE + DISABLE}, []),
        # A debug script may have been run after the migrations.
        (CREATE + ENABLE, {"debug.sql": DISABLE}, ["rls-disabled 1"]),
    ],
)
def test_migrations_and_other_files(migration, files, expected):
    assert scan(migration, **files) == expected


LOOP = "do $$ begin for t in select tablename from pg_tables loop execute {}; end loop; end $$;"
LIST = "do $$ begin foreach t in array array['a', 'b'] loop execute {}; end loop; end $$;"


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        # We can't know the tables, but we do know that the loop opens some.
        (
            LOOP.format("format('alter table %I.%I disable row level security', s, t)"),
            ["rls-disabled 1"],
        ),
        (
            LOOP.format("'create policy p on ' || quote_ident(t) || ' using (true)'"),
            ["public-write-policy 1"],
        ),
        (LOOP.format("format('drop policy %I on %I', p, t)"), []),
        (CREATE + LIST.format("format('alter table %s enable row level security', t)"), []),
        (
            CREATE + LIST.format("format('create policy \"%s all\" on %I using (true)', t, t)")
            + ENABLE,
            ["public-write-policy 1"],
        ),
        # Doubled quotes inside the text
        (
            LIST.format("'create policy p on a using (auth.role() = \'\'authenticated\'\')'"),
            ["public-write-policy 1"],
        ),
        # A list of tables that we have never seen
        (
            CREATE + "do $$ begin foreach t in array names loop execute "
            "format('alter table %I enable row level security', t); end loop; end $$;",
            ["rls-set-in-a-loop 1"],
        ),
    ],
)  # fmt: skip
def test_loops(sql, expected):
    assert scan(sql) == expected


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("revoke all privileges on a, b from anon, authenticated;", []),
        ("revoke all on a from anon; revoke all on table a from authenticated;", []),
        ("revoke insert, update on a from anon, authenticated;", ["table-without-rls 1"]),
        (
            "revoke all on a from anon, authenticated; grant select on a to anon;",
            ["table-without-rls 1"],
        ),
        (
            "revoke all on a from anon, authenticated;"
            "grant all on all tables in schema public to anon;",
            ["table-without-rls 1"],
        ),
        ("grant usage on schema app to public; create table app.b (x int);" + ENABLE,
         ["table-without-rls 1"]),
        ("grant usage on schema auth to anon; create table auth.b (x int);" + ENABLE, []),
    ],
)  # fmt: skip
def test_who_may_use_a_table(sql, expected):
    assert scan(CREATE + sql) == expected


@pytest.mark.parametrize(
    ("condition", "found"),
    [
        ("auth.role() = 'authenticated'::text", True),
        ("( SELECT auth.uid() AS uid) IS NOT NULL", True),
        ("auth.uid() is not null and auth.uid() = user_id", False),
        ("auth.role() = 'service_role'", False),
    ],
)
def test_signed_in_conditions(condition, found):
    assert bool(scan(f"create policy p on a for update using ({condition});")) == found


def test_insert_advice_uses_with_check():
    sql = "create policy p on a for insert with check (true);"
    (finding,) = t14.check(Repo(Path(), {MIGRATIONS + "1.sql": sql}))
    assert "`with check (" in finding.guidance and "`using (" not in finding.guidance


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
    LIST.format("format('create policy p on %I using (true)', t)"), "revoke all on a from anon;",
    "grant all on all tables in schema public to anon;", "select into a", "drop schema a;",
    "a.", "create ", "create table a;", "create table a.", "drop table a,", "enable row level ",
    "alter table a disable row level security;", "create policy p on a ", "using (", "do $$ begin ",
    "do $$execute 'enable row level security' pg_class$$;create table a(x int);", "-- \t",
]  # fmt: skip


@pytest.mark.parametrize("piece", HOSTILE)
def test_hostile_file_is_read_in_linear_time(piece):
    start = time.process_time()
    scan("create policy p on a using (" + piece * (199_000 // len(piece)))
    scan(piece * (199_000 // len(piece)))
    assert time.process_time() - start < 5  # takes well under a second


def test_many_tables_and_loops():
    loop = "do $$begin execute 'enable row level security' from pg_class; end$$;"
    files = [
        "".join(f"create table t{f}_{i}(x int);{loop}" for i in range(1900)) for f in range(20)
    ]
    start = time.process_time()
    scan(*files)
    assert time.process_time() - start < 30  # takes a few seconds
