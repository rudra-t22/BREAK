"""Threat 8: choosing between harmless roles at sign-up is part of many apps.

BREAK can't know which roles are harmless. So if the database seems to choose between a few fixed
ones, the finding stays, as a question.
"""

from pathlib import Path

import pytest

from breaksec.checks.auth import t08_self_assigned_role
from breaksec.models import Finding, Label, Repo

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


def reported(
    value: str, before: str = "", declared: str = "", code: str = SIGN_UP
) -> list[Finding]:
    sql = DATABASE.replace("DECLARED", declared).replace("BEFORE", before).replace("VALUE", value)
    files = {"src/Join.tsx": code, "supabase/migrations/1.sql": sql, "package.json": "{}"}
    return t08_self_assigned_role.check(Repo(Path(), files))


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
def test_a_choice_between_fixed_roles_is_a_question(value, before, declared) -> None:
    for role in ("seller", "dispatcher", "hr", "boss"):
        texts = [text.replace("seller", role) for text in (value, before, declared)]
        [finding] = reported(*texts)
        assert finding.label is Label.MANUAL_CHECK and "fixed roles" in finding.message


def test_a_role_from_the_form_as_it_is() -> None:
    [finding] = reported(f"coalesce({SENT}, 'buyer')")
    assert finding.label is Label.DETECT_ONLY


@pytest.mark.parametrize(
    ("value", "before", "declared"),
    [
        (f"case when {SENT} = 'admin' then 'admin' else 'user' end", "", ""),
        (f"case when {SENT} in ('user', 'admin') then {SENT} else 'user' end", "", ""),
        (
            f"case when {SENT} = 'pal' then 'pal' when {SENT} = 'x' then 'owner' else 'a' end",
            "",
            "",
        ),
        ("wanted", "if wanted not in ('a', 'superadmin') then wanted := 'a'; end if;", WANTED),
        (SENT, "if country in ('nl', 'be') then vat := 21; end if;", ""),
        (SENT, "vat := case when country = 'nl' then '21' else '0' end;", ""),
        ("wanted", "if country not in ('nl') then raise exception 'no'; end if;", WANTED),
    ],
)
def test_an_admin_or_a_choice_about_something_else_stays_sure(value, before, declared) -> None:
    [finding] = reported(value, before, declared)
    assert finding.label is Label.DETECT_ONLY


@pytest.mark.parametrize("call", ["auth.signUp", "auth.admin.createUser"])
@pytest.mark.parametrize("value", ["case when {} = 'hr' then 'hr' else 'pal' end", "{}"])
def test_a_sign_up_on_the_server(call: str, value: str) -> None:
    key = "options: { data: { role } }" if "signUp" in call else "user_metadata: { role }"
    code = f"""export async function POST(req) {{
  const {{ email, role }} = await req.json();
  await supabase.{call}({{ email, {key} }});
}}
"""
    sql = DATABASE.replace("DECLARED", "").replace("BEFORE", "")
    files = {
        "app/api/join/route.ts": code,
        "supabase/migrations/1.sql": sql.replace("VALUE", value.format(SENT)),
    }
    [finding] = t08_self_assigned_role.check(Repo(Path(), files))
    assert finding.label is (Label.DETECT_ONLY if value == "{}" else Label.MANUAL_CHECK)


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
    assert [f.label for f in reported(value, code=trusting)] == [Label.DETECT_ONLY]


HONO = """const Input = z.object({{ nickname: z.string(){} }});
export const app = new Hono();
app.patch("/me", signedIn, {}, async (c) => {{
  const changes = {};
  await db.update(members).set(changes).where(eq(members.id, c.get("userId")));
  return c.json({{ ok: true }});
}});
"""


@pytest.mark.parametrize(
    ("field", "validator", "value", "maybe"),
    [
        ("", 'zValidator("json", Input)', 'c.req.valid("json")', True),
        ("", 'zValidator("json", z.object({ name: z.string() }))', 'c.req.valid("json")', True),
        ("}).extend({ name: z.string()", 'zValidator("json", Input)', 'c.req.valid("json")', True),
        (", ...extra", 'zValidator("json", Input)', 'c.req.valid("json")', True),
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
def test_the_schema_of_a_hono_route(field: str, validator: str, value: str, maybe: bool) -> None:
    repo = Repo(Path(), {"src/members.ts": HONO.format(field, validator, value)})
    [finding] = t08_self_assigned_role.check(repo)
    assert finding.label is (Label.MANUAL_CHECK if maybe else Label.DETECT_ONLY)
