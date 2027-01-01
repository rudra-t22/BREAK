"""Threat 1: what counts as a check for an admin, and what needs none."""

from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.checks.auth._t01_answers import only_says_yes_or_no
from breaksec.models import Repo

ROUTE = "app/api/admin/me/route.ts"
ACTIONS = "app/admin/settings/actions.ts"


def reported(files: dict[str, str]) -> bool:
    return bool(t01_admin.check(Repo(Path(), files)))


def route(body: str) -> dict[str, str]:
    lines = "".join(f"  {line}\n" for line in body.split("\n"))
    start = 'import { auth } from "@/auth";\nexport async function GET(request: Request) {\n'
    return {ROUTE: f"{start}  const session = await auth();\n{lines}}}\n"}


ME = "const me = await prisma.user.findUnique({ where: { id: session.user.id } });\n"


@pytest.mark.parametrize(
    "body",
    [
        ME + 'return Response.json({ isAdmin: me?.role === "ADMIN" });',
        ME + 'const admin = me?.role === "ADMIN";\nreturn Response.json({ admin });',
        ME + 'if (!me) return Response.json(false);\nreturn Response.json(me.role === "ADMIN");',
        "const row = await prisma.admin.findFirst({ where: { userId: session.user.id } });\n"
        "return Response.json({ admin: Boolean(row), login: !!session });",
    ],
)
def test_everyone_may_ask_whether_they_are_an_admin(body: str) -> None:
    assert not reported(route(body))


@pytest.mark.parametrize(
    "body",
    [
        "return Response.json({ admins: await prisma.admin.findMany() });",
        ME + 'return Response.json({ admin: me?.role === "ADMIN", secret: me.apiKey });',
        ME + 'return Response.json({ admin: me?.role === "ADMIN", ...me });',
        ME + 'return Response.json(me?.role === "ADMIN" ? [] : await prisma.order.findMany());',
        ME + 'if (me?.role === "ADMIN") return Response.json(true);\nreturn Response.json(me);',
        # It answers with yes or no, but it does something too.
        "await prisma.order.deleteMany({});\nreturn Response.json({ admin: !!session });",
        "await sendInvoices();\nreturn Response.json({ admin: !!session });",
        "// return Response.json({ admin: true })\nreturn Response.json({ role: orders });",
    ],
)
def test_other_answers_need_a_check(body: str) -> None:
    code = route(body)[ROUTE]
    assert not only_says_yes_or_no(Repo(Path(), {ROUTE: code}), ROUTE, 0, len(code))


def exported(check: str, sql: str = "") -> bool:
    body = f"const supabase = await createClient();\n{check}\n"
    files = route(body + 'return Response.json(await supabaseAdmin.from("customers").select("*"));')
    return reported(files | ({"supabase/migrations/1.sql": sql} if sql else {}))


STOP = "return new Response(null, { status: 404 });"
IS_ADMIN = (
    "create function public.is_admin() returns boolean language sql security definer as $$ "
    "select {} $$;"
)


@pytest.mark.parametrize(
    "check",
    [
        f'const {{ data: allowed }} = await supabase.rpc("is_admin");\nif (!allowed) {STOP}',
        f'const {{ data }} = await supabase.rpc("has_role", {{ _role: "admin" }});\n'
        f"if (!data) {STOP}",
    ],
)
def test_the_database_knows_who_is_an_admin(check: str) -> None:
    assert not exported(check)
    assert not exported(
        check, IS_ADMIN.format("exists (select 1 from admins where id = auth.uid())")
    )


@pytest.mark.parametrize(
    "check",
    [
        f'const {{ data: open }} = await supabase.rpc("is_open");\nif (!open) {STOP}',
        f'const {{ data }} = await supabase.rpc("has_role", {{ _role: "guest" }});\n'
        f"if (!data) {STOP}",
        f'const {{ data, error }} = await supabase.rpc("is_admin");\nif (error) {STOP}',
        'const { data } = await supabase.rpc("is_admin");',
        f'// await supabase.rpc("is_admin")\nif (!session) {STOP}',
    ],
)
def test_an_answer_that_nobody_uses(check: str) -> None:
    assert exported(check)


def test_a_function_in_the_database_that_says_yes_to_everyone() -> None:
    check = f'const {{ data: allowed }} = await supabase.rpc("is_admin");\nif (!allowed) {STOP}'
    assert exported(check, IS_ADMIN.format("true"))


def owner_action(check: str) -> bool:
    return reported(
        {
            ACTIONS: '"use server";\nimport { requireOwner } from "@/lib/owner";\n'
            "export async function close() {\n  await requireOwner();\n"
            "  await prisma.shop.updateMany({ data: { open: false } });\n}\n",
            "lib/owner.ts": "export async function requireOwner() {\n"
            "  const session = await auth();\n"
            f'  const owners = (process.env.OWNER_EMAILS ?? "").split(",");\n  {check}\n}}\n',
        }
    )


def test_a_list_of_owners_in_the_settings() -> None:
    stop = 'throw new Error("Not allowed");'
    assert not owner_action(f"if (!owners.includes(session?.user.email)) {stop}")
    assert owner_action(f"if (!session) {stop}")
    assert owner_action(f"if (!session?.user.email) {stop}\n  console.log(owners);")


MIDDLEWARE = """export default auth((req) => {
  if (req.auth?.user.role === "ADMIN") return NextResponse.next();
  BODY
});
export const config = { matcher: ["/backoffice/:path*", "/api/:path*"] };
"""
REFUSED = "return NextResponse.json({}, { status: 403 });"


def test_an_address_that_only_decides_how_the_middleware_says_no() -> None:
    page = "export default async function Page() {\n  return <p>{await payouts()}</p>;\n}\n"

    def open_to_all(body: str) -> bool:
        middleware = MIDDLEWARE.replace("BODY", body)
        return reported({"app/backoffice/page.tsx": page, "middleware.ts": middleware})

    api = 'if (req.nextUrl.pathname.startsWith("/api/"))'
    login = 'return NextResponse.redirect(new URL("/login", req.url));'
    assert not open_to_all(f"{api} {REFUSED}\n  {login}")
    assert open_to_all(f"{api} {REFUSED}\n  return NextResponse.next();")
