"""Doors of Supabase and Firebase: who can read and change which table?"""

import json
import time
from pathlib import Path

import pytest

from breaksec.doors import tables
from breaksec.models import Repo

EVERYONE, ACCOUNT, OWN = "everyone", "account", "account, own"
CERTAIN, UNSURE = "certain", "unsure"
START = """create table boats (id uuid, owner_id uuid, name text, harbour_id uuid);
create table people (id uuid, role text default 'skipper');
alter table boats enable row level security;
alter table people enable row level security;
"""


def doors_of(**files):
    repo = Repo(Path("app"), {name.replace("__", "/"): text for name, text in files.items()})
    return tables.check(repo), tables.not_checked(repo)


def supabase(sql, **more):
    package = json.dumps({"dependencies": {"@supabase/supabase-js": "2"}})
    files = {"package.json": package, "supabase/migrations/1_start.sql": sql, **more}
    return doors_of(**files)[0]


def who(doors):
    """The name of each door -> who can open it."""
    return {d.name: d.opens.value + (", own" if d.personal else "") for d in doors}


def read_answer(condition, before="", to=""):
    policy = f"create policy p on boats for select {to} using ({condition});"
    answers = who(supabase(START + before + policy))
    (name,) = [name for name in answers if name.startswith("read") and name.endswith("boats")]
    return answers[name]


@pytest.mark.parametrize(
    "condition, expected",
    [
        ("true", EVERYONE),
        ("name <> 'secret'", EVERYONE),
        ("role = 'admin'", EVERYONE),  # about the row, not about the visitor
        ("auth.uid() is not null", ACCOUNT),
        ("(select auth.role()) = 'authenticated'", ACCOUNT),
        ("auth.role() = 'service_role'", CERTAIN),
        ("false", CERTAIN),
        ("auth.uid() = owner_id", OWN),
        ("((( SELECT auth.uid() AS uid))::text = (owner_id)::text)", OWN),
        ("auth.uid() <> owner_id", ACCOUNT),
        ("auth.uid() = owner_id and name = 'x'", OWN),
        ("name = 'x' or auth.uid() = owner_id", EVERYONE),
        ("auth.uid() = '7c9e6679-7425-40de-944b-e07fc1f90ae7'", CERTAIN),
        ("auth.jwt() -> 'app_metadata' ->> 'role' = 'admin'", CERTAIN),
        ("auth.jwt() -> 'user_metadata' ->> 'role' = 'admin'", ACCOUNT),
        ("(auth.jwt() -> 'app_metadata' ->> 'role') = 'member'", ACCOUNT),
        ("auth.jwt() ->> 'email' = 'boss@example.com'", CERTAIN),
        ("auth.jwt() ->> 'email' like '%@example.com'", UNSURE),
        ("exists (select 1 from people where id = auth.uid() and role = 'warden')", CERTAIN),
        ("(select role from people where id = auth.uid()) = 'warden'", CERTAIN),
        ("auth.uid() in (select id from people where role in ('warden', 'boss'))", CERTAIN),
        ("exists (select 1 from people where id = auth.uid() and role = 'skipper')", ACCOUNT),
        ("exists (select 1 from people where id = auth.uid() and (role = 'boss' or role = 'skipper'))",  # noqa: E501
         ACCOUNT),
        ("exists (select 1 from people where role = 'warden')", UNSURE),  # true for everyone
        ("not exists (select 1 from people where id = auth.uid() and role = 'warden')", UNSURE),
        ("exists (select 1 from staff where user_id = auth.uid())", UNSURE),
        ("harbour_id in (select harbour_id from crew where user_id = auth.uid())", OWN),
        ("can_see_boat(id)", UNSURE),
        ("auth.uid() = owner_id or can_see_boat(id)", UNSURE),
    ],
)  # fmt: skip
def test_who_gets_through_a_condition(condition, expected):
    assert read_answer(condition) == expected


@pytest.mark.parametrize(
    "to, condition, expected",
    [
        ("to authenticated", "true", ACCOUNT),
        ("to anon", "true", EVERYONE),
        ("to service_role", "true", CERTAIN),
        ("to anon, authenticated", "true", EVERYONE),
    ],
)
def test_the_role_of_the_policy_counts(to, condition, expected):
    assert read_answer(condition, to=to) == expected


HAS_ROLE = """create function has_role(_id uuid, _role text) returns boolean language sql
security definer as $$ select exists (select 1 from people where id = _id and role = _role) $$;
"""


def test_a_function_is_replaced_by_what_it_returns():
    assert read_answer("public.has_role(auth.uid(), 'warden')", HAS_ROLE) == CERTAIN
    assert read_answer("has_role(auth.uid(), 'skipper')", HAS_ROLE) == ACCOUNT
    assert read_answer("has_role(owner_id, 'warden')", HAS_ROLE) == UNSURE
    mine = """create function mine(boat uuid) returns boolean language plpgsql as $$
    begin return exists (select 1 from crew where crew.boat_id = boat and user_id = auth.uid());
    end $$;"""
    assert read_answer("mine(id)", mine) == OWN


@pytest.mark.parametrize(
    "hole",
    [
        "create policy mine on people for update using (auth.uid() = id);",
        """create function new_user() returns trigger language plpgsql security definer as $$ begin
        insert into people values (new.id, new.raw_user_meta_data->>'role'); return new; end $$;""",
    ],
)
def test_a_role_that_people_can_give_themselves_proves_nothing(hole):
    condition = "exists (select 1 from people where id = auth.uid() and role = 'warden')"
    assert read_answer(condition, hole) == UNSURE


def test_uses_with_the_same_answer_are_one_door():
    doors = supabase(
        START
        + "create policy a on boats for select using (true);\n"
        + "create policy b on boats for all to authenticated using (auth.uid() = owner_id);\n"
    )
    assert who(doors) == {
        "read table boats": EVERYONE,
        "change and delete from table boats": OWN,
        "read, change and delete from table people": CERTAIN,
    }
    assert not any(door.look for door in doors)  # a public list is ordinary
    assert {d.name: d.line for d in doors}["read table boats"] == 5


def test_a_table_without_rls_is_open():
    (door,) = supabase("\ncreate table boats (id uuid);")
    assert who([door]) == {"read, change and delete from table boats": EVERYONE}
    assert door.line == 2 and "without a login" in door.look
    (door,) = supabase(
        "create table boats (id uuid); revoke all on boats from anon, authenticated;"
    )
    assert door.opens == CERTAIN


def test_taking_over_the_row_of_somebody_else():
    policy = """create policy p on boats for update to authenticated
    using (true) with check (auth.uid() = owner_id);"""
    (door,) = [d for d in supabase(START + policy) if d.name == "change table boats"]
    assert door.opens == ACCOUNT and not door.personal and door.look


def test_a_restrictive_policy_only_takes_away():
    policies = """create policy a on boats for select using (true);
    create policy b on boats as restrictive for select using (auth.uid() = owner_id);"""
    assert who(supabase(START + policies))["read table boats"] == OWN


def test_rls_that_may_not_be_on_is_not_a_promise():
    package = json.dumps({"dependencies": {"@supabase/supabase-js": "2"}})
    files = {
        "package.json": package,
        "supabase/migrations/1.sql": "create table boats (id uuid);",
        "supabase/extra.sql": "alter table boats enable row level security;",
    }
    doors, _ = doors_of(**files)
    assert {door.opens.value for door in doors} <= {UNSURE, EVERYONE}


def function(body, extra="", more="security definer"):
    sql = f"""create table coins (user_id uuid, amount int);
    alter table coins enable row level security;
    create function add_credit(p_user uuid, n int) returns void language plpgsql {more} as $$
    {body} $$; {extra}"""
    (door,) = [d for d in supabase(sql) if d.name == "call function add_credit"]
    return door


ADD = "update coins set amount = amount + n where user_id = p_user;"


@pytest.mark.parametrize(
    "body, extra, expected",
    [
        (f"begin {ADD} end", "", EVERYONE),
        (f"begin if n <= 0 then raise exception 'no'; end if; {ADD} end", "", EVERYONE),
        (f"begin if auth.uid() is null then raise exception 'no'; end if; {ADD} end", "", ACCOUNT),
        (f"begin if auth.uid() is distinct from p_user then return; end if; {ADD} end", "", OWN),
        # Without a login this comparison is null, and nothing is refused.
        (f"begin if auth.uid() <> p_user then raise exception 'no'; end if; {ADD} end", "", UNSURE),
        (f"begin {ADD} if auth.uid() is null then return; end if; end", "", EVERYONE),
        ("begin update coins set amount = n where user_id = auth.uid(); end", "", OWN),
        ("declare me uuid := auth.uid(); begin insert into coins values (me, n); end", "", OWN),
        (f"begin {ADD} end", "revoke execute on function add_credit from anon;", EVERYONE),
        (f"begin {ADD} end", "revoke execute on function add_credit from public, anon;", ACCOUNT),
        (
            f"begin {ADD} end",
            "revoke all on function add_credit(uuid, int) from public, anon, authenticated;",
            CERTAIN,
        ),
    ],
)
def test_functions_that_a_browser_can_call(body, extra, expected):
    door = function(body, extra)
    assert who([door])[door.name] == expected and door.does == "changes"


def test_a_function_with_the_rights_of_the_visitor_is_held_back_by_rls():
    assert function(f"begin {ADD} end", more="").opens == CERTAIN


def test_triggers_are_no_doors():
    sql = "create function f() returns trigger language plpgsql as $$ begin return new; end $$;"
    assert supabase(sql) == []


def test_storage_buckets():
    sql = """insert into storage.buckets (id, name, public)
      values ('photos', 'photos', true), ('letters', 'letters', false);
    create policy a on storage.objects for insert to authenticated
      with check (bucket_id = 'photos' and (storage.foldername(name))[1] = auth.uid()::text);
    create policy b on storage.objects for select to authenticated using (bucket_id = 'letters');
    create policy c on storage.objects for select using (bucket_id = 'dashboard' and false);"""
    assert who(supabase(sql)) == {
        "read storage bucket photos": EVERYONE,
        "add to storage bucket photos": OWN,
        "change and delete from storage bucket photos": CERTAIN,
        "read storage bucket letters": ACCOUNT,
        "change and delete from storage bucket letters": CERTAIN,
        "read storage bucket dashboard": UNSURE,  # nobody made it in SQL, so it may be public
        "change and delete from storage bucket dashboard": CERTAIN,
    }


def test_a_view_skips_the_rules_of_its_table():
    view = "create view boat_list {} as select name from boats;"
    assert who(supabase(START + view.format("")))["read view boat_list"] == EVERYONE
    safe = supabase(START + view.format("with (security_invoker = true)"))
    assert who(safe)["read view boat_list"] == CERTAIN


# --- Firebase ---


def firestore(rules):
    text = "service cloud.firestore { match /databases/{db}/documents {\n" + rules + "\n} }"
    return doors_of(**{"firestore.rules": text})[0]


ROLE = "get(/databases/$(db)/documents/users/$(request.auth.uid)).data.role"


@pytest.mark.parametrize(
    "condition, expected",
    [
        ("true", EVERYONE),
        ("resource.data.published == true", EVERYONE),
        ("request.time < timestamp.date(2030, 1, 1)", EVERYONE),
        ("request.auth != null", ACCOUNT),
        ("request.auth.uid != null && resource.data.x == 1", ACCOUNT),
        ("request.auth.uid == resource.data.ownerId", OWN),
        ("request.auth.uid in resource.data.members", OWN),
        ("request.auth.uid in [resource.data.a, resource.data.b]", OWN),
        ("request.auth.uid == boat", OWN),
        ("request.auth.uid == 'abc123'", CERTAIN),
        ("request.auth.token.admin == true", CERTAIN),
        ("request.auth.token.role == 'user'", ACCOUNT),
        ("request.auth.token.email == 'boss@example.com'", CERTAIN),
        ("request.auth.token.email.matches('.*@example.com')", UNSURE),
        (f"{ROLE} == 'warden'", CERTAIN),
        (f"{ROLE} == 'member'", ACCOUNT),
        ("exists(/databases/$(db)/documents/admins/$(request.auth.uid))", CERTAIN),
        ("exists(/databases/$(db)/documents/users/$(request.auth.uid))", ACCOUNT),
        ("exists(/databases/$(db)/documents/boats/$(boat)/crew/$(request.auth.uid))", OWN),
        ("isBoss()", UNSURE),
        ("!(request.auth.uid == resource.data.ownerId)", UNSURE),
        ("(request.auth != null || true) && false", CERTAIN),
        ("false", CERTAIN),
    ],
)
def test_who_gets_through_a_firestore_rule(condition, expected):
    doors = firestore("match /boats/{boat} { allow read: if " + condition + "; }")
    assert who(doors) == (
        {"read, change and delete from collection boats": CERTAIN}
        if expected == CERTAIN
        else {
            "read collection boats": expected,
            "change and delete from collection boats": CERTAIN,
        }
    )
    assert {door.line for door in doors} == {2}


def test_a_firestore_role_that_people_can_write_themselves():
    users = "match /users/{id} { allow write: if request.auth.uid == id; }\n"
    boats = "match /boats/{b} { allow read: if " + ROLE + " == 'warden'; }"
    assert who(firestore(users + boats))["read collection boats"] == UNSURE


def test_the_id_in_new_data_protects_only_new_documents():
    rule = "match /boats/{b} { allow write: if request.resource.data.owner == request.auth.uid; }"
    answers = who(firestore(rule))
    assert answers["add to collection boats"] == OWN
    assert answers["change collection boats"] == ACCOUNT


def test_a_rule_for_everything_opens_each_collection():
    doors = firestore(
        "match /{all=**} { allow read: if true; }\nmatch /boats/{b} { allow read: if false; }"
    )
    assert who(doors)["read collection boats"] == EVERYONE


def test_realtime_database():
    rules = {
        "rules": {
            "boats": {".read": True, "$id": {".write": "data.child('owner').val() === auth.uid"}},
            "wall": {".read": "auth != null", ".write": "auth != null"},
            "office": {".read": "root.child('admins').child(auth.uid).exists()"},
        }
    }
    doors, _ = doors_of(**{"database.rules.json": json.dumps(rules, indent=1)})
    assert who(doors) == {
        "read database path boats": EVERYONE,
        "change and delete from database path boats": OWN,
        "read, change and delete from database path wall": ACCOUNT,
        "read database path office": CERTAIN,
    }


# --- What BREAK can't judge ---


def test_missing_rules_are_said():
    package = json.dumps({"dependencies": {"@supabase/supabase-js": "2"}})
    _, notes = doors_of(**{"package.json": package})
    assert len(notes) == 1 and "Supabase dashboard" in notes[0]
    code = 'import "@supabase/x"; supabase.from("boats"); supabase.storage.from("photos")'
    sql = "create table other (id int);"
    _, notes = doors_of(**{"package.json": package, "a.ts": code, "db.sql": sql})
    assert len(notes) == 1 and "1 Supabase table(s)" in notes[0]
    code = 'import { getFirestore } from "firebase/firestore";'
    _, notes = doors_of(**{"a.ts": code})
    assert len(notes) == 1 and "Firebase console" in notes[0]
    assert doors_of(**{"a.ts": "export const a = 1"}) == ([], [])


def test_plain_postgres_and_test_files_have_no_doors():
    assert doors_of(**{"db.sql": "create table boats (id int);"})[0] == []
    assert supabase("", **{"supabase/tests/a.sql": "create table boats (id int);"}) == []


@pytest.mark.parametrize(
    "sql",
    [
        "create policy p on boats using (" + "(" * 60_000 + ")" * 60_000 + ");",
        "create policy p on boats using (" + "exists (select " * 20_000 + ")" * 20_000 + ");",
        "create policy p on boats using (" + "a = 1 or " * 50_000 + "true);",
        "".join(
            f"create function f{i}(a int) returns int language sql as "
            f"$$ select f{i + 1}(a) + f{i + 1}(a) + f{i + 1}(a) $$;"
            for i in range(3_000)
        )
        + "create policy p on boats using (f0(1) = 1);" * 300,
        "create function f() returns int language plpgsql as $$ declare a int; "
        + "select a || a into a from boats;" * 5_000
        + "$$;",
        "create policy p on storage.objects using (bucket_id = 'b');" * 3
        + "".join(f"create policy p{i} on storage.objects using (bucket_id = 'b{i}');"
                  for i in range(3_000)),
    ],
)  # fmt: skip
def test_hostile_sql_stays_quick(sql):
    start = time.perf_counter()
    supabase(START + sql)
    assert time.perf_counter() - start < 15


def test_hostile_firebase_rules_stay_quick():
    start = time.perf_counter()
    firestore("match /a/{b} { allow read: if true; }\n" * 1_900)
    firestore(
        "function f(a) { return f(a) || f(a) || f(a); } match /a/{b} { allow read: if f(1); }"
    )
    firestore("match /a/{b} { allow read: if " + "(" * 9_000 + "; }")
    assert time.perf_counter() - start < 15
