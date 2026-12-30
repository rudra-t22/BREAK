"""A rule that lets people write must limit the writer in every branch of an "or".

scan and doors each judge the database rules themselves, so these lists are asked of both.
"""

from collections import Counter
from pathlib import Path

import pytest

from breaksec.checks.auth._policies import Who, databases
from breaksec.checks.secrets import t14_public_database
from breaksec.doors._supabase import Supabase
from breaksec.models import Repo

OPEN = [
    "published",
    "auth.uid() = user_id or published",
    "published or auth.uid() = user_id",
    "auth.uid() = user_id or true",
    "auth.uid() = user_id or auth.uid() is not null",
    "auth.uid() = user_id or (org_id is null and published)",
    "(auth.uid() = user_id and published) or (select auth.uid()) is not null",
    "(select auth.uid()) is not null and published",
    "auth.uid() is null or auth.uid() = user_id",
    "is_admin() or status = 'draft'",
    "exists (select 1 from members m where m.user_id = auth.uid()) or published",
]
LIMITED = [
    "auth.uid() = user_id",
    "(select auth.uid()) = user_id and published",
    "auth.uid() = user_id or is_admin()",
    "auth.uid() = user_id or auth.jwt() ->> 'role' = 'admin'",
    "auth.uid() = user_id or exists (select 1 from admins a where a.user_id = auth.uid())",
    "auth.uid() = user_id or can_edit(id)",
    "org_id in (select org_id from members where user_id = auth.uid())",
    "published and (auth.uid() = user_id or is_admin())",
    "auth.uid() = user_id or false",
]


def repo(policy: str) -> Repo:
    sql = f"""
    create table public.posts (id uuid primary key, user_id uuid, org_id uuid,
      status text, published boolean);
    alter table public.posts enable row level security;
    {policy};
    """
    files = {"supabase/migrations/1_a.sql": sql, "package.json": '{"@supabase/supabase-js": "2"}'}
    return Repo(Path(), files, frozenset(), (), Counter(), frozenset(), ())


def policy(command: str, condition: str, extra: str = "") -> str:
    clause = "with check" if command == "insert" else "using"
    return f"create policy p on public.posts {extra} for {command} {clause} ({condition})"


def judged(command: str, condition: str) -> tuple[bool, bool, bool]:
    """(scan reports it, scan's judge says open, doors says anyone or any account)"""
    app = repo(policy(command, condition))
    rules = databases(app)[0]
    asked = "update" if command == "all" else command
    words = {"insert": "add to", "update": "change", "delete": "delete"}[asked]
    door = next(d for d in Supabase(rules).doors() if words in d.name and "posts" in d.name)
    open_door = door.opens == "everyone" or door.opens == "account" and not door.personal
    return bool(t14_public_database.check(app)), rules.who("posts", asked) is Who.OPEN, open_door


@pytest.mark.parametrize("command", ["update", "delete", "all"])
@pytest.mark.parametrize("condition", OPEN)
def test_a_branch_that_does_not_limit_the_writer(command, condition):
    reported, judge_open, door_open = judged(command, condition)
    assert reported and judge_open and door_open


@pytest.mark.parametrize("command", ["update", "delete", "all", "insert"])
@pytest.mark.parametrize("condition", LIMITED)
def test_every_branch_limits_the_writer(command, condition):
    reported, judge_open, door_open = judged(command, condition)
    assert not reported and not judge_open and not door_open


def test_anyone_can_add_around_the_owner():
    reported, judge_open, door_open = judged("insert", "auth.uid() = user_id or published")
    assert reported and judge_open and door_open


@pytest.mark.parametrize("condition", ["published", "length(status) between 1 and 20"])
def test_a_form_may_check_only_what_is_written(condition):
    """doors still lists it as open to everyone. It is no mistake by itself."""
    reported, judge_open, _ = judged("insert", condition)
    assert not reported and not judge_open


@pytest.mark.parametrize("condition", ["published", "auth.uid() = user_id or published"])
def test_reading_public_rows_is_normal(condition):
    assert not t14_public_database.check(repo(policy("select", condition)))


def test_a_restrictive_policy_limits_the_open_one():
    both = policy("update", "published") + "; create policy own on public.posts as restrictive "
    assert not t14_public_database.check(repo(both + "for update using (auth.uid() = user_id)"))
