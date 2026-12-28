"""Attacks from the second review (docs/REVIEW.md) on the checks for threats 3, 13 and 14."""

import time
from pathlib import Path

import pytest

from breaksec.checks.secrets import env_files, t03_browser_secrets, t14_public_database
from breaksec.models import Repo

CREATE = "create table public.notes (id int);\n"
MIGRATION = "supabase/migrations/1_a.sql"


def rules(check, files):
    repo = Repo(Path(), files, frozenset(files))
    return [f.rule_id.rsplit(".", 1)[1] for f in check.check(repo)]


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({MIGRATION: "-- migrate:down\n" + CREATE}, "sql-not-checked"),
        ({"supabase/migrations/1_a.down.sql": CREATE}, "sql-not-checked"),
        ({MIGRATION: "copy x from stdin;\n" + CREATE}, "sql-not-checked"),
        (
            {MIGRATION: CREATE, "docs/old.sql": "alter table notes enable row level security;"},
            "rls-only-outside-migrations",
        ),
        (
            {MIGRATION: CREATE, "docs/old.sql": "revoke all on notes from anon, authenticated;"},
            "table-without-rls",
        ),
        (
            {
                MIGRATION: CREATE
                + "alter table notes enable row level security;"
                + "create policy p on notes using (true);",
                "docs/old.sql": "drop policy p on notes;",
            },
            "public-write-policy",
        ),
        (
            {
                MIGRATION: CREATE
                + "alter table notes enable row level security, disable row level security;"
            },
            "rls-disabled",
        ),
    ],
)
def test_sql_cannot_be_hidden(files, expected):
    assert expected in rules(t14_public_database, files=files)


def test_two_slashes_in_a_string_do_not_hide_a_secret():
    code = 'fetch("//api.x.com/?k=" + process.env.NEXT_PUBLIC_OPENAI_API_KEY)'
    assert rules(t03_browser_secrets, files={"a.ts": code}) == ["secret-in-public-variable"]
    assert rules(t03_browser_secrets, files={"a.ts": "f(); // " + code}) == []


def test_env_files_in_very_deep_folders_are_reported_not_checked():
    files = {"d/" * 900 + f"{i}/.env": "A=1" for i in range(20)}
    start = time.process_time()
    assert "gitignore-too-big" in rules(env_files, files=files)
    assert time.process_time() - start < 3
