"""Apps that use other words than "admin" and "user", or let the database decide."""

from pathlib import Path

import pytest

from breaksec.checks.auth import (
    t01_admin,
    t02_object_owner,
    t08_self_assigned_role,
    t14_private_tables,
)
from breaksec.checks.input import t11_pages
from breaksec.checks.secrets import t14_firebase, t14_public_database
from breaksec.models import Label, Repo

NEXT = {"package.json": '{"dependencies": {"next": "15", "@supabase/supabase-js": "2"}}'}
EXPRESS = {"package.json": '{"dependencies": {"express": "4"}}'}


def found(module, files, app=NEXT):
    return [(f.path, f.line) for f in module.check(Repo(Path(), app | files))]


# --- Threat 1: a role with a name of its own ---

SESSION = """import { cookies } from "next/headers";
export async function whoIsThere() {
  const key = (await cookies()).get("sid")?.value;
  if (!key) return null;
  return db.session.findUnique({ where: { key } }).then((s) => s?.person);
}
export async function isPilot() {
  const person = await whoIsThere();
  return person?.role === "pilot";
}
"""


@pytest.mark.parametrize(
    "check, quiet",
    [
        ('if (person?.role !== "pilot") return new Response("No", { status: 403 });', True),
        ("if (!person?.isDispatcher) notFound();", True),
        ('if (person?.kind !== "dispatcher") redirect("/");', True),
        ("if (person?.dispatcher !== true) notFound();", True),
        ('if (!(await isPilot())) return new Response("No", { status: 403 });', True),
        # Everybody with an account gets through these.
        ('if (!person) return new Response("No", { status: 401 });', False),
        ('if (!person?.isVerified) return new Response("No", { status: 401 });', False),
        ('if (!person || person.is_banned) return new Response("No", { status: 401 });', False),
    ],
)
def test_a_role_with_another_name(check, quiet):
    route = (
        'import { whoIsThere, isPilot } from "@/lib/session";\n'
        "export async function GET() {\n  const person = await whoIsThere();\n"
        f"  {check}\n  return Response.json(await db.flight.findMany());\n}}\n"
    )
    files = {"lib/session.ts": SESSION, "app/api/admin/flights/route.ts": route}
    where = [] if quiet else [("app/api/admin/flights/route.ts", 2)]
    assert found(t01_admin, files) == where


GUARDS = """exports.needLogin = (req, res, next) => {
  if (!req.session.uid) return res.sendStatus(401);
  next();
};
exports.requireCrew = async (req, res, next) => {
  const row = await db.one("select is_crew from people where id = $1", [req.session.uid]);
  if (!row.is_crew) return res.status(403).end();
  next();
};
"""
CREW = """const express = require("express");
const { needLogin, requireCrew } = require("./guards");
const app = express();
app.get("/crew/shifts", requireCrew, async (req, res) => res.json(await db.any("select 1")));
app.get("/crew/salaries", needLogin, async (req, res) => res.json(await db.any("select 2")));
"""


def test_an_area_for_staff():
    files = {"guards.js": GUARDS, "server.js": CREW}
    [finding] = t01_admin.check(Repo(Path(), EXPRESS | files))
    assert (finding.line, finding.label) == (5, Label.MANUAL_CHECK)
    # The word in the address proves nothing if the code knows no such role.
    renamed = {
        "guards.js": GUARDS.replace("rew", "ast"),
        "server.js": CREW.replace("requireCrew", "requireCast"),
    }
    assert found(t01_admin, renamed, EXPRESS) == []


def test_the_staff_of_a_shop_are_not_an_area():
    files = {"guards.js": GUARDS, "server.js": CREW.replace('"/crew', '"/ships/:id/crew')}
    assert found(t01_admin, files, EXPRESS) == []


# --- Threat 2 ---


def api(body, name="trips"):
    return {f"app/api/{name}/[id]/route.ts": body, "lib/session.ts": SESSION}


GET_TRIP = """import { whoIsThere } from "@/lib/session";
export async function GET(req, { params }) {
  const pilot = await whoIsThere();
  if (!pilot) return new Response("No", { status: 401 });
  const { id } = await params;
  const trip = await prisma.trip.findUnique({ where: { id } });
  CHECK
  return Response.json(trip);
}
"""


@pytest.mark.parametrize(
    "check, quiet",
    [
        ('if (trip.pilotId !== pilot.id) return new Response("No", { status: 404 });', True),
        ('if (pilot.id !== trip.bookedBy) return new Response("No", { status: 404 });', True),
        ('const label = trip.pilotId === pilot.id ? "Mine" : "Not mine";', False),
        ("", False),
    ],
)
def test_the_visitor_has_another_name(check, quiet):
    files = api(GET_TRIP.replace("CHECK", check))
    assert bool(found(t02_object_owner, files)) != quiet


def test_a_check_for_another_method_does_not_count():
    page = """import { whoIsThere } from "../../../lib/session";
export default async function handler(req, res) {
  const me = await whoIsThere();
  if (!me) return res.status(401).end();
  if (req.method === "DELETE") {
    await prisma.trip.deleteMany({ where: { id: req.query.id, userId: me.id } });
    return res.end();
  }
  if (req.method === "PATCH") {
    await prisma.trip.update({ where: { id: req.query.id }, data: { note: "x" } });
    return res.end();
  }
}
"""
    files = {"pages/api/trips/[id].ts": page, "lib/session.ts": SESSION}
    assert found(t02_object_owner, files) == [("pages/api/trips/[id].ts", 10)]
    own = "  const t = await prisma.trip.findFirst({ where: { userId: me.id } });\n"
    before = f'{own}  if (req.method === "D'
    files["pages/api/trips/[id].ts"] = page.replace('  if (req.method === "D', before)
    assert found(t02_object_owner, files) == []


WALKS = """const app = require("express")();
app.get("/walks", async (req, res) => res.json(await db.any("select * from walks LIMITS")));
app.get("/walks/:id", async (req, res) => {
  res.json(await db.one("select * from walks where id = $1", [req.params.id]));
});
app.delete("/walks/:id", async (req, res) => {
  res.json(await db.none("delete from walks where id = $1", [req.params.id]));
});
"""


def test_rows_from_a_public_list():
    listed = {"server.js": WALKS.replace("LIMITS", "order by name")}
    assert found(t02_object_owner, listed, EXPRESS) == [("server.js", 7)]  # still not for changes
    own = WALKS.replace("LIMITS", "where user_id = $1").replace('$1"))', '$1", [req.session.uid]))')
    assert len(found(t02_object_owner, {"server.js": own}, EXPRESS)) == 2
    private = {"server.js": WALKS.replace("LIMITS", "").replace("walks", "messages")}
    assert len(found(t02_object_owner, private, EXPRESS)) == 2


# --- Threat 8: the database lets people choose ---

PEOPLE = """create table profiles (id uuid primary key references auth.users, name text,
  role text not null default 'reader');
alter table profiles enable row level security;
create policy "own row" on profiles for update using (auth.uid() = id);
create policy "librarians delete" on books for delete using (
  exists (select 1 from profiles where id = auth.uid() and role = 'librarian'));
"""
TRIGGER = """create function new_person() returns trigger language plpgsql security definer as $$
begin
  insert into public.profiles (id, role)
  values (new.id, VALUE);
  return new;
end $$;
create trigger person after insert on auth.users for each row execute function new_person();
"""
MIGRATION = "supabase/migrations/1_people.sql"


@pytest.mark.parametrize(
    "extra, quiet",
    [
        ("", False),
        ("revoke update (role) on profiles from authenticated;", False),  # does nothing
        (
            "revoke update on profiles from anon, authenticated;"
            "grant update (name) on profiles to authenticated;",
            True,
        ),
        (
            "create function keep() returns trigger language plpgsql as $$ begin "
            "new.role := old.role; return new; end $$; create trigger keep before update on "
            "profiles for each row execute function keep();",
            True,
        ),
    ],
)
def test_a_policy_for_the_own_row_with_the_role(extra, quiet):
    expected = [] if quiet else [(MIGRATION, 4)]
    assert found(t08_self_assigned_role, {MIGRATION: PEOPLE + extra}) == expected


def test_a_role_that_nothing_uses_gives_no_rights():
    unused = PEOPLE.split('create policy "librarians')[0]
    assert found(t08_self_assigned_role, {MIGRATION: unused}) == []


@pytest.mark.parametrize(
    "value, label",
    [
        ("new.raw_user_meta_data->>'role'", Label.MANUAL_CHECK),
        ("'reader'", None),
        ("case when new.raw_user_meta_data->>'role' in ('reader') then 'reader' end", None),
    ],
)
def test_a_trigger_that_copies_the_role(value, label):
    safe = PEOPLE.replace("for update", "for select")
    files = {MIGRATION: safe, "supabase/migrations/2_new.sql": TRIGGER.replace("VALUE", value)}
    got = t08_self_assigned_role.check(Repo(Path(), NEXT | files))
    assert [(f.line, f.label) for f in got] == ([(4, label)] if label else [])


def test_buyers_and_sellers_may_choose():
    sql = PEOPLE.replace("librarian", "seller").replace("for update", "for select")
    copies = TRIGGER.replace("VALUE", "new.raw_user_meta_data->>'role'")
    assert found(t08_self_assigned_role, {MIGRATION: sql + copies}) == []


SIGN_UP = """"use client";
import { setDoc, doc } from "firebase/firestore";
export function Form() {
  const [rank, setRank] = useState("reader");
  const save = (uid) => setDoc(doc(db, "users", uid), { name: "a", role: ROLE });
}
"""


@pytest.mark.parametrize(
    "role, rule, count",
    [
        ("rank", "request.auth.uid == uid", 1),
        ('"reader"', "request.auth.uid == uid", 0),
        ("rank", "request.auth.uid == uid && request.resource.data.role == 'reader'", 0),
    ],
)
def test_a_role_from_a_form_in_firestore(role, rule, count):
    rules = (
        "service cloud.firestore { match /databases/{d}/documents {\n"
        f"match /users/{{uid}} {{ allow read, write: if {rule}; }} }} }}\n"
    )
    files = {"components/form.tsx": SIGN_UP.replace("ROLE", role), "firestore.rules": rules}
    assert len(found(t08_self_assigned_role, files)) == count


def test_the_request_mixed_with_the_old_row():
    route = """export async function PUT(req) {
  const old = await load();
  const row = { ...old, ...(await req.json())EXTRA };
  await pool.query("update users set bio = $1, role = $2 where id = $3", [row.bio, row.role, 5]);
}
"""
    path = "app/api/me/route.ts"
    assert found(t08_self_assigned_role, {path: route.replace("EXTRA", "")}) == [(path, 3)]
    ours = route.replace("EXTRA", ", role: old.role")
    assert found(t08_self_assigned_role, {path: ours}) == []


# --- Threat 14: who may read ---


@pytest.mark.parametrize(
    "table, columns, reported",
    [
        ("adopters", "id uuid, name text, phone text", True),
        ("invoices", "id uuid, customer_id uuid, total int", True),
        ("restaurants", "id uuid, name text, phone text", False),
        ("badges", "id uuid, user_id uuid, title text", False),
    ],
)
def test_private_tables_that_everyone_reads(table, columns, reported):
    sql = (
        f"create table {table} ({columns});\nalter table {table} enable row level security;\n"
        f"create policy p on {table} for select using (true);\n"
    )
    assert found(t14_private_tables, {MIGRATION: sql}) == ([(MIGRATION, 3)] if reported else [])
    owner = {MIGRATION: sql.replace("(true)", "(auth.uid() = customer_id)")}
    assert found(t14_private_tables, owner) == []


def test_a_contact_form_may_be_open():
    sql = (
        "create table NAME (id int, body text);\nalter table NAME enable row level security;\n"
        "create policy send on NAME for insert to anon with check (true);\n"
    )
    forms = {MIGRATION: sql.replace("NAME", "contact_requests")}
    assert found(t14_public_database, forms) == []
    assert found(t14_public_database, {MIGRATION: sql.replace("NAME", "scores")}) == [
        (MIGRATION, 3)
    ]


@pytest.mark.parametrize(
    "name, write, reported",
    [
        ("tides", "false", False),
        ("tides", "request.auth.token.admin == true", False),
        ("tides", "request.auth != null && request.auth.uid == request.resource.data.by", True),
        ("payrolls", "false", True),
    ],
)
def test_a_list_that_only_the_makers_change(name, write, reported):
    rules = (
        "service cloud.firestore { match /databases/{d}/documents {\n"
        f"match /{name}/{{id}} {{\nallow read: if true;\nallow create: if {write};\n}} }} }}\n"
    )
    lines = [line for _, line in found(t14_firebase, {"firestore.rules": rules})]
    assert (3 in lines) == reported


def test_ejs_pages():
    page = "<%- include('head') %>\n<p><%= post.body %></p>\n<p><%- post.body %></p>\n"
    assert found(t11_pages, {"views/post.ejs": page}) == [("views/post.ejs", 3)]


@pytest.mark.parametrize(
    "text",
    [
        "create table profiles (" + "role text, " * 30_000 + ");",
        "const a = " + "me.is_a.b " * 30_000,
        "if (" + "a.b === " * 30_000,
        "`where role = " * 20_000,
    ],
)
def test_hostile_files_stay_quick(text):
    import time

    start = time.process_time()
    files = {MIGRATION: text, "app/staff/a/page.tsx": "export default function P() {" + text}
    for module in (t01_admin, t02_object_owner, t08_self_assigned_role, t14_private_tables):
        module.check(Repo(Path(), NEXT | files))
    assert time.process_time() - start < 10
