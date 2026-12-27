"""What the case folders can't show: messages, odd files, matchers and speed."""

import time
from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin, t02_object_owner, t08_self_assigned_role
from breaksec.checks.auth._t01_middleware import _address, matcher_covers
from breaksec.checks.auth.t01_admin import is_admin_path
from breaksec.models import Repo

CHECKS = (t01_admin, t02_object_owner, t08_self_assigned_role)
PAGE = "export default function AdminPage() {\n  return <h1>Admin</h1>;\n}\n"


def scan(files):
    return [f for module in CHECKS for f in module.check(Repo(Path(), files))]


def lines(text, path="app/api/a/route.ts"):
    return [(f.rule_id.split(".")[1], f.line) for f in scan({path: text})]


@pytest.mark.parametrize(
    "path, admin",
    [
        ("app/admin/page.tsx", True),
        ("src/app/[locale]/(admin)/users/page.tsx", True),
        ("apps/web/app/api/super-admin/route.ts", True),
        ("actions/admin.ts", True),
        ("app/administration/page.tsx", False),
        ("app/admin/login/page.tsx", False),
        ("admin/app/page.tsx", False),  # the name of the project
    ],
)
def test_admin_paths(path, admin):
    assert is_admin_path(path) == admin


def test_address():
    assert _address("(shop)/admin/users/[id]/page.tsx") == "/admin/users/[id]"
    assert _address("admin/index.tsx") == "/admin"
    assert _address("api/admin/export.ts") == "/api/admin/export"


@pytest.mark.parametrize(
    "matcher, url, covers",
    [
        ("/admin/:path*", "/admin", True),
        ("/admin/:path*", "/admin/users/5", True),
        ("/admin/:path*", "/administrators", False),
        ("/admin/:path*", "/api/admin", False),
        ("/admin", "/admin/users", False),
        ("/admin(.*)", "/admin/users", True),
        ("/admin/(.*)", "/admin", False),
        ("/((?!api|_next/static|.*\\\\.png$).*)", "/admin", True),
        ("/((?!api|_next/static|.*\\\\.png$).*)", "/api/admin", False),
        ("/(admin|staff)/:path*", "/admin", None),
    ],
)
def test_matchers(matcher, url, covers):
    assert matcher_covers(matcher, url) is covers


def test_an_unclear_matcher_is_reported():
    middleware = (
        "export async function middleware(request) {\n"
        '  if ((await getToken({ req: request }))?.role !== "admin") return new Response("No");\n'
        "}\n"
        'export const config = { matcher: ["/(admin|staff)/:path*"] };\n'
    )
    [finding] = scan({"middleware.ts": middleware, "app/admin/page.tsx": PAGE})
    assert "could not work out" in finding.message


def test_comments_and_odd_characters_hide_nothing():
    assert lines("// await requireAdmin();\n" + PAGE, "app/admin/page.tsx") == [("t01", 2)]
    assert lines("\ufeff// a\r\n" + PAGE, "app/admin/page.tsx") == [("t01", 2)]
    # "/*" in a page's text does not start a comment.
    page = PAGE.replace("Admin<", "Open app/* or don't<")
    assert lines("const a = <p>/*</p>;\n" + page, "app/admin/page.tsx") == [("t01", 2)]


@pytest.mark.parametrize(
    "line",
    [
        'const clean = (u) => u.replace(/\\/*$/, "");',
        "const files = <p>Allowed: image/*</p>;",
        "const ok = (u) => /[/*]/.test(u);",
        "const help = <p>Press ` to open</p>;",
    ],
)
def test_ordinary_text_hides_no_code(line):
    text = f"{line}\n{PAGE}{line}\n/* end */\n"
    assert lines(text, "app/admin/page.tsx") == [("t01", 2)]


def test_an_unfinished_line_does_not_stop_the_check():
    route = "export async function POST(req) {\n  await User.create(await req.json());\n}\n"
    files = {"app/a/route.ts": route, "b.ts": "User.create(a)\n  const a ="}
    assert [f.path for f in scan(files)] == ["app/a/route.ts"]


def test_a_helper_that_calls_itself():
    text = "function a() {\n  return b();\n}\nfunction b() {\n  return a();\n}\n"
    page = "export default function Page() {\n  a();\n  return <p />;\n}\n"
    assert lines(text + page, "app/admin/page.tsx") == [("t01", 7)]


def test_a_webhook_has_no_signed_in_visitor():
    route = (
        "export async function POST(req) {\n"
        "  const body = await req.json();\n"
        "  await prisma.shipment.update({ where: { id: body.id }, data: { sent: true } });\n"
        "}\n"
    )
    assert scan({"app/api/shipments/route.ts": route}) != []
    assert scan({"app/api/webhooks/carrier/route.ts": route}) == []
    # Only the address counts, not the name of the project.
    assert scan({"apps/webhook-app/app/api/shipments/route.ts": route}) != []
    # A long comment inside the query hides nothing.
    long = route.replace("{ where", "/* " + "a" * 12_000 + " */ { where")
    assert scan({"app/api/shipments/route.ts": long}) != []


def test_message_names_the_key_that_skips_rls():
    route = (
        "export async function GET(req, { params }) {\n"
        '  return Response.json(await db().from("orders").select().eq("id", params.id));\n'
        "}\n"
    )
    [finding] = scan({"app/api/a/route.ts": route})
    assert "may already prevent" in finding.message
    [finding] = scan({"app/api/a/route.ts": route + "const key = process.env.SERVICE_ROLE_KEY;\n"})
    assert "secret key" in finding.message


@pytest.mark.parametrize(
    "call, reported",
    [
        ("await isAdmin();", True),
        ("await isAdmin()", True),  # without semicolons
        ('if (!(await isAdmin())) return new Response("No", { status: 403 });', False),
        ("const ok = await isAdmin();\n  if (!ok) return;", False),
        ("await requireAdmin();", False),
    ],
)
def test_a_yes_or_no_answer_must_be_used(call, reported):
    helpers = (
        'async function isAdmin() {\n  return (await getRole()) === "admin";\n}\n'
        'async function requireAdmin() {\n  if (!(await isAdmin())) redirect("/");\n}\n'
    )
    route = f"export async function GET() {{\n  {call}\n  return Response.json([]);\n}}\n"
    assert bool(lines(helpers + route, "app/api/admin/route.ts")) is reported


@pytest.mark.parametrize(
    "table, reported",
    [("order_items", True), ("user_settings", True), ("menu_items", False), ("settings", False)],
)
def test_a_private_table_with_a_public_looking_ending(table, reported):
    route = (
        "export async function GET(req, { params }) {\n"
        f'  return Response.json(await db().from("{table}").select().eq("id", params.id));\n'
        "}\n"
    )
    assert bool(lines(route)) is reported


@pytest.mark.parametrize(
    "rule, reported",
    [
        ("public.is_team_member(team_id)", False),
        ("(auth.jwt() ->> 'sub') = owner", False),
        ("is_published(id)", True),
    ],
)
def test_policies_that_use_a_helper(rule, reported):
    route = (
        "export async function GET(req, { params }) {\n"
        '  return Response.json(await db().from("projects").select().eq("id", params.id));\n'
        "}\n"
    )
    sql = f'create policy "p" on public.projects using ({rule});\n'
    assert bool(scan({"app/api/a/route.ts": route, "supabase/migrations/1.sql": sql})) is reported


@pytest.mark.parametrize(
    "call",
    [
        "supabase.auth.admin.updateUserById(id, { app_metadata: { role: body.role } })",
        "client.users.updateUserMetadata(id, { publicMetadata: { role: body.role } })",
        "client.users.updateUser(id, { privateMetadata: { role: body.role } })",
    ],
)
def test_a_role_from_the_request_in_user_administration(call):
    route = (
        "export async function POST(req) {{\n  const body = await req.json();\n  await {};\n}}\n"
    )
    assert lines(route.format(call)) == [("t08", 3)]
    assert lines(route.format(call.replace("body.role", '"member"'))) == []


@pytest.mark.parametrize("other, reported", [("buyer", False), ("admin", True)])
def test_a_sign_up_that_picks_between_two_constants(other, reported):
    action = (
        '"use server";\n'
        "export async function signUp(formData) {\n"
        f'  const role = formData.get("type") === "seller" ? "seller" : "{other}";\n'
        "  await supabase.auth.signUp({ options: { data: { role } } });\n"
        "}\n"
    )
    assert bool(lines(action, "app/signup/actions.ts")) is reported


HOSTILE = [
    *("(", "{", "/*", "`", "\\'", "(/[", "if (", "const {", "const {a:{", "import {", "a.", "f("),
    *('.from("x")', '.from("x").eq("id", id)', '.from("x").eq("id", ', "!process.env.A"),
    *("db.a.update({where:{id},", "prisma.user.create({data:{...body,role:body.role,"),
    *("\nexport default a(", "\nfunction a(", "a.userId === b.c ", '("use server"', "S.parse("),
]


@pytest.mark.parametrize("unit", HOSTILE)
def test_hostile_files_are_quick(unit):
    start = "export async function POST(req, { params }) {\n  const body = await req.json();\n"
    text = start + unit * (199_000 // len(unit))
    files = {"app/admin/route.ts": text, "app/x/route.ts": text, "middleware.ts": text}
    began = time.perf_counter()
    scan(files)
    assert time.perf_counter() - began < 15  # about 4 seconds at most on a normal PC


@pytest.mark.parametrize(
    "text",
    [
        "export default function Page() {\n  return /* %s */ 1;\n}\n",
        "export async function POST(req) {\n  User.create({}).x /* %s */ 1;\n}\n",
        '"use server";\nexport async function save(a /* %s */ 1) {}\n',
        "export default a /* %s */ 1",
        'export default function Page() {redirect("/")} /* %s */ 1',
    ],
)
def test_long_comments_are_quick(text):
    files = dict.fromkeys(["app/admin/page.tsx", "app/x/route.ts"], text % ("a" * 190_000))
    began = time.perf_counter()
    scan(files)
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize(
    "table, field, reported",
    [
        ("rooms", "nightly_rate", False),  # something for sale, which everyone may see
        ("workbooks", "price", False),
        ("rooms", "door_code", True),
        ("rooms", "generated", True),  # contains "rate", but is not a price
        ("health_records", "heartRate", True),
        ("assets", "purchasePrice", True),
        ("orders", "price", True),  # somebody's own order
    ],
)
def test_things_for_sale_are_public(table, field, reported):
    route = (
        "export async function POST(req) {\n"
        "  const body = await req.json();\n"
        f'  const {{ data: row }} = await supabase.from("{table}")'
        '.select().eq("id", body.id).single();\n'
        f"  return Response.json(row.{field});\n"
        "}\n"
    )
    assert bool(lines(route)) is reported
    assert lines(route.replace("select()", "delete()")) != []  # changing it is something else
