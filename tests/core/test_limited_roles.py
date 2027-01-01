"""Threat 8: choosing between harmless roles at sign-up is part of many apps.

It is a mistake as soon as the database also accepts other roles, or accepts any role at all.
"""

from pathlib import Path

import pytest

from breaksec.checks.auth import t08_self_assigned_role
from breaksec.models import Repo

SIGN_UP = """export function Join() {
  const [role, setRole] = useState("buyer");
  const join = () => supabase.auth.signUp({ email, password, options: { data: { role } } });
  return <button onClick={join}>Join</button>;
}
"""
SENT = "new.raw_user_meta_data ->> 'role'"

DATABASE = """create table public.profiles (id uuid primary key, role text not null);
alter table public.profiles enable row level security;
create policy "admins read" on public.profiles for select
  using (exists (select 1 from profiles p where p.id = auth.uid() and p.role = 'admin'));
create function public.new_account() returns trigger language plpgsql security definer as $$
DECLARED
begin
  BEFORE
  insert into public.profiles (id, role) values (new.id, VALUE);
  return new;
end; $$;
create trigger t after insert on auth.users for each row execute function public.new_account();
"""


def reported(value: str, before: str = "", declared: str = "", code: str = SIGN_UP) -> bool:
    sql = DATABASE.replace("DECLARED", declared).replace("BEFORE", before).replace("VALUE", value)
    files = {"src/Join.tsx": code, "supabase/migrations/1.sql": sql, "package.json": "{}"}
    return bool(t08_self_assigned_role.check(Repo(Path(), files)))


WANTED = f"declare wanted text := {SENT};"


@pytest.mark.parametrize(
    ("value", "before", "declared"),
    [
        (f"case when {SENT} = 'seller' then 'seller' else 'buyer' end", "", ""),
        (f"case {SENT} when 'seller' then 'seller' else 'buyer' end", "", ""),
        (f"case when {SENT} in ('buyer', 'seller') then {SENT} else 'buyer' end", "", ""),
        ("wanted", "if wanted not in ('buyer', 'seller') then wanted := 'buyer'; end if;", WANTED),
        (
            "wanted",
            "if wanted not in ('buyer', 'seller') then raise exception 'no'; end if;",
            WANTED,
        ),
    ],
)
def test_only_harmless_roles(value: str, before: str, declared: str) -> None:
    assert not reported(value, before, declared)


@pytest.mark.parametrize(
    ("value", "before", "declared"),
    [
        (SENT, "", ""),
        (f"coalesce({SENT}, 'buyer')", "", ""),
        (f"case when {SENT} = 'admin' then 'admin' else 'buyer' end", "", ""),
        (f"case when {SENT} is null then 'buyer' else {SENT} end", "", ""),
        (f"case when {SENT} = 'seller' then 'seller' else {SENT} end", "", ""),
        (SENT, f"-- case when {SENT} = 'seller' then 'seller' else 'buyer' end", ""),
        ("wanted", "if wanted not in ('buyer', 'admin') then wanted := 'buyer'; end if;", WANTED),
        ("wanted", "if wanted not in ('buyer', 'seller') then raise notice 'odd'; end if;", WANTED),
        ("wanted", "if other not in ('buyer', 'seller') then wanted := 'buyer'; end if;", WANTED),
        ("wanted", "-- if wanted not in ('buyer') then wanted := 'buyer'; end if;", WANTED),
    ],
)
def test_other_roles_get_through(value: str, before: str, declared: str) -> None:
    assert reported(value, before, declared)


def test_the_app_looks_at_the_metadata_itself() -> None:
    value = f"case when {SENT} = 'seller' then 'seller' else 'buyer' end"
    trusting = SIGN_UP + "export const isAdmin = (user) => user.user_metadata?.role === 'admin';\n"
    assert reported(value, code=trusting)


HONO = """const Input = z.object({{ nickname: z.string(){} }});
export const app = new Hono();
app.patch("/me", signedIn, {}, async (c) => {{
  const changes = {};
  await db.update(members).set(changes).where(eq(members.id, c.get("userId")));
  return c.json({{ ok: true }});
}});
"""


@pytest.mark.parametrize(
    ("field", "validator", "value", "fine"),
    [
        ("", 'zValidator("json", Input)', 'c.req.valid("json")', True),
        ("", 'zValidator("json", z.object({ name: z.string() }))', 'c.req.valid("json")', True),
        (", role: z.string()", 'zValidator("json", Input)', 'c.req.valid("json")', False),
        (
            ', role: z.enum(["pal", "moderator"])',
            'zValidator("json", Input)',
            'c.req.valid("json")',
            False,
        ),
        ("", 'zValidator("json", Input)', "await c.req.json()", False),
        ("", 'zValidator("query", Input)', 'c.req.valid("json")', False),
        ("", '/* zValidator("json", Input) */ log', 'c.req.valid("json")', False),
    ],
)
def test_the_schema_of_a_hono_route(field: str, validator: str, value: str, fine: bool) -> None:
    repo = Repo(Path(), {"src/members.ts": HONO.format(field, validator, value)})
    assert bool(t08_self_assigned_role.check(repo)) != fine
