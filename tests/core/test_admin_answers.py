"""Threat 1: BREAK sees something that may make an admin page or route fine. Then it asks a person.

It never says nothing: the ninth review showed real mistakes behind each of these signs.
"""

from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.models import Label, Repo

ROUTE = "app/api/admin/me/route.ts"
ACTIONS = "app/admin/settings/actions.ts"
SURE, ASKS = Label.DETECT_ONLY, Label.MANUAL_CHECK


def label(files: dict[str, str]) -> Label | None:
    found = t01_admin.check(Repo(Path(), files))
    assert len(found) < 2
    return found[0].label if found else None


def route(body: str, method: str = "GET") -> dict[str, str]:
    lines = "".join(f"  {line}\n" for line in body.split("\n"))
    start = (
        f'import {{ auth }} from "@/auth";\nexport async function {method}(request: Request) {{\n'
    )
    return {ROUTE: f"{start}  const session = await auth();\n{lines}}}\n"}


# --- It only says yes or no ---

ME = "const me = await prisma.user.findUnique({ where: { id: session.user.id } });\n"


@pytest.mark.parametrize(
    "body",
    [
        ME + 'return Response.json({ isAdmin: me?.role === "ADMIN" });',
        ME + 'const isAdmin = me?.role === "ADMIN";\nreturn Response.json({ isAdmin });',
        "const row = await prisma.admin.findFirst({ where: { userId: session.user.id } });\n"
        "return Response.json({ admin: Boolean(row), login: !!session });",
    ],
)
def test_am_i_an_admin(body: str) -> None:
    assert label(route(body)) is ASKS


@pytest.mark.parametrize(
    "body",
    [
        "return Response.json({ admins: await prisma.admin.findMany() });",
        "const all = await prisma.user.findMany();\n"
        'return Response.json(all.map((u) => ({ ...u, isAdmin: u.role === "ADMIN" })));',
        "await prisma.order.deleteMany({});\nreturn Response.json({ admin: !!session });",
        "// return Response.json({ isAdmin: !!session })\nreturn Response.json(await secrets());",
        'log("isAdmin: Boolean(row)");\nreturn Response.json(await secrets());',
        # These four were silent in the version that the ninth review looked at.
        "const { userId } = await request.json();\n"
        'const { error } = await supabaseAdmin.rpc("set_role", { userId, role: "admin" });\n'
        "return Response.json({ success: !error });",
        'await verifySeller(request.url, "admin");\nreturn Response.json({ ok: true });',
        "const { id } = await request.json();\n"
        'const { error } = await supabaseAdmin.rpc("approve_seller", { id });\n'
        "return Response.json({ ok: !error });",
        "const body = await request.json();\nsettings.adminOnly = body.on;\n"
        "return Response.json({ ok: !!body.on });",
    ],
)
def test_other_answers_are_surely_a_mistake(body: str) -> None:
    assert label(route(body, "POST")) is SURE


@pytest.mark.parametrize(
    "body",
    [
        ME + 'return Response.json({ admin: me?.role === "ADMIN", secret: me.apiKey });',
        ME + 'return Response.json({ admin: me?.role === "ADMIN", ...me });',
    ],
)
def test_more_than_yes_or_no_is_still_reported(body: str) -> None:
    assert label(route(body))


def test_an_express_route_that_makes_somebody_an_admin() -> None:
    code = """import express from "express";
const app = express();
app.post("/admin/promote/:id", (req, res) => {
  users[req.params.id].role = "admin";
  res.json({ ok: users[req.params.id].role === "admin" });
});
"""
    assert label({"package.json": '{"dependencies": {"express": "5"}}', "server.js": code})


# --- The database, or a list in the settings, knows who is an admin ---

STOP = "return new Response(null, { status: 404 });"


def exported(check: str) -> Label | None:
    body = f"const supabase = await createClient();\n{check}\n"
    return label(
        route(body + 'return Response.json(await supabaseAdmin.from("customers").select("*"));')
    )


@pytest.mark.parametrize(
    "check",
    [
        f'const {{ data: allowed }} = await supabase.rpc("is_admin");\nif (!allowed) {STOP}',
        f'const {{ data }} = await supabase.rpc("has_role", {{ _role: "admin" }});\n'
        f"if (!data) {STOP}",
        'const { data } = await supabase.rpc("is_admin");',
        # Wrong, and silent before the ninth review: the caller says who is asked about.
        "const body = await request.json();\nconst { data: allowed } = await supabase.rpc("
        f'"is_admin", {{ uid: body.adminId }});\nif (!allowed) {STOP}',
        "const body = await request.json();\nconst { data: allowed } = await supabase.rpc("
        f'"has_role", {{ _user_id: body.userId, _role: "admin" }});\nif (!allowed) {STOP}',
        'const allowed = (process.env.OWNER_EMAILS ?? "").split(",");\n'
        f'if (!allowed.includes(request.headers.get("x-email"))) {STOP}',
        'const allowed = (process.env.OWNER_EMAILS ?? "").split(",");\nconst body = await '
        f"request.json();\nif (!session) {STOP}\nif (!allowed.includes(body.email)) {STOP}",
        'const allowed = (process.env.OWNER_EMAILS ?? "").split(",");\n'
        f'if (!allowed.includes(session?.user?.email ?? "")) {STOP}',
    ],
)
def test_the_database_or_a_list_knows_the_admins(check: str) -> None:
    assert exported(check) is ASKS


@pytest.mark.parametrize(
    "check",
    [
        f'const {{ data: open }} = await supabase.rpc("is_open");\nif (!open) {STOP}',
        f'// await supabase.rpc("is_admin")\nif (!session) {STOP}',
        "const body = await request.json();\nconst { data: ok } = await supabase.rpc("
        f'"is_team_owner", {{ team: body.teamId }});\nif (!ok) {STOP}',
    ],
)
def test_the_database_is_asked_something_else(check: str) -> None:
    assert exported(check) is SURE


OWNERS = 'const owners = (process.env.ADMIN_EMAILS ?? "").split(",");\n'
NOT_ONE = "if (!owners.includes(session.user.email))"


@pytest.mark.parametrize(
    "check",
    [
        'await mail(process.env.ADMIN_EMAIL, "exported");',
        "const to = process.env.ADMIN_EMAIL;\nawait mail(to);",
        "log(process.env.GITHUB_OWNER_ID);",
        f"if (!process.env.ADMIN_EMAIL) {STOP}",
        f'const to = process.env.ADMIN_EMAIL;\nif (!to.includes("@")) {STOP}\nawait mail(to);',
        f"await mail(process.env.ADMIN_EMAIL);\nif (!session) {STOP}",
        f"{OWNERS}await mail(owners);",
        f"{OWNERS}if (!owners) {STOP}",
        f'{OWNERS}{NOT_ONE} console.log("return");',
        f"{OWNERS}{NOT_ONE} {{\n  if (strict) {{ {STOP} }}\n}}",
        f"{OWNERS}{NOT_ONE} {{\n  owners.map((o) => {{ return o; }});\n}}",
        f"{OWNERS}if (owners.includes(session.user.email)) {STOP}",
        f"{OWNERS}// {NOT_ONE} {STOP}",
    ],
)
def test_a_setting_that_stops_nobody(check: str) -> None:
    assert exported(check) is SURE


@pytest.mark.parametrize(
    "stop", [STOP, f"{{\n  log(1);\n  {STOP}\n}}", "throw new Error('no');", "{ redirect('/'); }"]
)
def test_a_list_that_stops_the_others(stop: str) -> None:
    found = route(f"{OWNERS}{NOT_ONE} {stop}\nreturn Response.json(await payouts());")
    assert label(found) is ASKS
    [finding] = t01_admin.check(Repo(Path(), found))
    assert "seems to let only people in whom your settings name" in finding.message


def test_a_helper_that_sends_an_email_to_the_admin() -> None:
    code = {
        "app/api/admin/purge/route.ts": 'import { tell } from "@/lib/tell";\n'
        "export async function POST() {\n  await prisma.user.deleteMany({});\n"
        "  await tell();\n  return Response.json({});\n}\n",
        "lib/tell.ts": "export async function tell() {\n"
        '  await mail(process.env.ADMIN_EMAIL, "purged");\n}\n',
    }
    assert label(code) is SURE


def owner_action(check: str) -> Label | None:
    return label(
        {
            ACTIONS: '"use server";\nimport { requireOwner } from "@/lib/owner";\n'
            "export async function close() {\n  await requireOwner();\n"
            "  await prisma.shop.updateMany({ data: { open: false } });\n}\n",
            "lib/owner.ts": "export async function requireOwner() {\n"
            f"  const session = await auth();\n  {check}\n}}\n",
        }
    )


def test_a_list_of_owners_in_a_helper() -> None:
    owners = 'const owners = (process.env.OWNER_EMAILS ?? "").split(",");\n  '
    stop = 'throw new Error("Not allowed");'
    assert owner_action(f"{owners}if (!owners.includes(session?.user.email)) {stop}") is ASKS
    assert owner_action(f"if (!session) {stop}") is SURE


def test_a_layout_that_asks_the_database() -> None:
    layout = "export default async function Layout({ children }) {\n"
    layout += '  const { data } = await supabase.rpc("is_admin");\n  if (!data) notFound();\n'
    layout += "  return children;\n}\n"
    page = "export default async function Page() {\n  return <p>{await payouts()}</p>;\n}\n"
    assert label({"app/admin/page.tsx": page, "app/admin/layout.tsx": layout}) is ASKS
    # In the browser it protects nothing.
    client = '"use client";\n' + page.replace("return", 'await supabase.rpc("is_admin");\n  return')
    assert label({"app/admin/page.tsx": client}) is SURE


# --- The middleware ---

MIDDLEWARE = """export default auth((req) => {
  if (req.auth?.user.role === "ADMIN") return NextResponse.next();
  BODY
});
export const config = { matcher: ["/backoffice/:path*", "/api/:path*"] };
"""
REFUSED = "return NextResponse.json({}, { status: 403 });"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            f'if (req.nextUrl.pathname.startsWith("/api/")) {REFUSED}\n'
            '  return NextResponse.redirect(new URL("/login", req.url));',
            ASKS,
        ),
        # Nobody is stopped at the other addresses.
        (f'if (req.nextUrl.pathname.startsWith("/api/")) {REFUSED}', SURE),
        (
            f'if (req.nextUrl.pathname.startsWith("/api/")) {REFUSED}\n'
            '  if (req.auth) return NextResponse.redirect(new URL("/login", req.url));',
            SURE,
        ),
        # The middleware checks another address, and lets everybody else go on.
        (f'if (req.nextUrl.pathname.startsWith("/api/reports")) {REFUSED}', SURE),
        (
            f'if (req.nextUrl.pathname.startsWith("/reports")) {{ {REFUSED} }}\n'
            "  return NextResponse.next();",
            SURE,
        ),
    ],
)
def test_a_middleware_for_some_addresses(body: str, expected: Label) -> None:
    page = "export default async function Page() {\n  return <p>{await payouts()}</p>;\n}\n"
    middleware = MIDDLEWARE.replace("BODY", body)
    assert label({"app/backoffice/page.tsx": page, "middleware.ts": middleware}) is expected


def guarded(check: str, matcher: str = '"/admin/:path*"', url: str = "admin/page") -> Label | None:
    """A page or route without a check of its own, and this middleware"""
    page = "export default async function Page() {\n  return <p>{await payouts()}</p>;\n}\n"
    get = "export async function GET() {\n  return Response.json(await payouts());\n}\n"
    middleware = (
        "export async function middleware(req) {\n  const session = await auth();\n"
        f"  {check}\n  return NextResponse.next();\n}}\n"
        f"export const config = {{ matcher: [{matcher}] }};\n"
    )
    file = f"app/{url}.ts" + ("x" if url.endswith("page") else "")
    return label({file: page if url.endswith("page") else get, "middleware.ts": middleware})


ONLY_US = (
    OWNERS
    + "  if (!owners.includes(session.user.email)) return new Response(null, { status: 403 });"
)
ASKS_DB = 'const { data } = await supabase.rpc("is_admin");\n  if (!data) return redirect(req);'


@pytest.mark.parametrize("check", [ONLY_US, ASKS_DB])
def test_a_middleware_that_seems_to_ask(check: str) -> None:
    assert guarded(check) is ASKS
    assert guarded(f'if (req.nextUrl.pathname.startsWith("/admin")) {{\n  {check}\n  }}') is ASKS
    assert guarded(check, '"/((?!_next|favicon).*)"', "api/admin/a/route") is ASKS


@pytest.mark.parametrize("check", [ONLY_US, ASKS_DB])
def test_a_middleware_for_other_addresses(check: str) -> None:
    for matcher in ('"/shop/:path*"', '"/reports/:path*", "/shop"', "...PLACES"):
        assert guarded(check, matcher) is SURE
    everywhere = '"/((?!_next|favicon).*)"'
    for asked in ('.startsWith("/shop")', ' === "/shop"', '.startsWith("/admin")'):
        code = f"if (req.nextUrl.pathname{asked}) {{\n  {check}\n  }}"
        assert guarded(code, everywhere, "api/admin/a/route") is SURE


def test_a_middleware_that_sends_an_email_to_the_admin() -> None:
    assert guarded('await mail(process.env.ADMIN_EMAIL, "a visitor");') is SURE
