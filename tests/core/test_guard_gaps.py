"""A guard only counts if it really stops the visitor, in `scan` and in `doors`."""

from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.doors import Opens, javascript
from breaksec.models import Repo

WIPE = "await prisma.user.deleteMany();"
NEXT = '{"dependencies": {"next": "16.0.0"}}'
ROLE = "if (s?.user?.role !== 'admin')"


def app(body, guard="", end="\n"):
    """A DELETE route under /api/admin, with its guard in lib/guard.ts."""
    route = (
        "import { auth } from '@/auth';\nimport { requireAdmin } from '@/lib/guard';\n"
        f"export async function DELETE(req) {{\n  {body}\n  return Response.json({{}});\n}}\n"
    )
    files = {"package.json": NEXT, "app/api/admin/users/route.ts": route}
    if guard:
        files["lib/guard.ts"] = "import { auth } from '@/auth';\n" + guard
    return Repo(Path(), {path: text.replace("\n", end) for path, text in files.items()})


def answers(repo):
    """What `scan` reports and what `doors` says."""
    (door,) = javascript.check(repo)
    return [f.rule_id.rpartition(".")[2] for f in t01_admin.check(repo)], door.opens


def catching(catch):
    return (
        "export async function requireAdmin() {\n  try {\n    const s = await auth();\n"
        f"    {ROLE} throw new Error('Forbidden');\n    return s.user;\n"
        f"  }} catch (e) {{\n    console.error(e);\n    {catch}\n  }}\n}}\n"
    )


IGNORES = f"await requireAdmin();\n  {WIPE}"
ASKS = f"const user = await requireAdmin();\n  if (!user) return new Response('', {{ status: 403 }});\n  {WIPE}"  # noqa: E501


@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    "catch",
    ["", "return null;", "return false;", "return NextResponse.json({}, { status: 403 });"],
)
def test_a_guard_that_catches_its_own_refusal(catch, end):
    found, opens = answers(app(IGNORES, catching(catch), end))
    assert found == ["admin-check-unclear"]
    assert opens is Opens.UNSURE


@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("catch", ["throw e;", "redirect('/login');", "return null;"])
def test_a_guard_that_still_stops(catch, end):
    body = ASKS if catch == "return null;" else IGNORES
    assert answers(app(body, catching(catch), end)) == ([], Opens.CERTAIN)


SOMETIMES = [
    "if (process.env.REQUIRE_ADMIN === 'true') await requireAdmin();",
    "if (req.confirm) { await requireAdmin(); }",
    "if (!req.skip) await requireAdmin();",
    "process.env.STRICT && (await requireAdmin());",
    "if (req.ok) log(); else await requireAdmin();",
    f"const s = await auth();\n  if (s && s.user.role !== 'admin') return new Response('', {{ status: 403 }});",  # noqa: E501,F541
    f"const s = await auth();\n  if (process.env.STRICT) {{\n    {ROLE} return new Response('', {{ status: 403 }});\n  }}",  # noqa: E501
]


@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("check", SOMETIMES)
def test_an_admin_check_that_only_runs_sometimes(check, end):
    guard = f"export async function requireAdmin() {{\n  const s = await auth();\n  {ROLE} throw new Error('no');\n}}\n"  # noqa: E501
    found, opens = answers(app(f"{check}\n  {WIPE}", guard, end))
    assert found
    assert opens is not Opens.CERTAIN


NO = "return new Response('', { status: 403 });"


@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    "check",
    [
        f"const s = await auth();\n  if (!s) return new Response('', {{ status: 401 }});\n  {ROLE} {NO}",  # noqa: E501
        f"const s = await auth();\n  if (!s?.user) return new Response('', {{ status: 401 }});\n  if (s && s.user.role !== 'admin') {NO}",  # noqa: E501
        f"const s = await auth();\n  {ROLE} {NO}",
        f"const s = await auth();\n  if (!s || s.user.role !== 'admin') {NO}",
        f"const s = await auth();\n  if (s?.user?.role !== 'admin' && s?.user?.role !== 'owner') {NO}",  # noqa: E501
        "if (req.method === 'DELETE') {\n    await requireAdmin();\n  }",
        "if (!req.user) {\n    return new Response('', { status: 401 });\n  } else {\n    await requireAdmin();\n  }",  # noqa: E501
        "if (process.env.LOG) log();\n  await requireAdmin();",
    ],
)
def test_an_admin_check_that_always_runs(check, end):
    guard = f"export async function requireAdmin() {{\n  const s = await auth();\n  {ROLE} throw new Error('no');\n}}\n"  # noqa: E501
    assert answers(app(f"{check}\n  {WIPE}", guard, end))[0] == []


@pytest.mark.parametrize(
    "read",
    [
        "const { userId } = await params;",
        "const userId = params.userId;",
        "const userId = (await params).userId;",
    ],
)
def test_the_admin_id_from_the_address(read):
    check = (
        f"{read}\n  const row = await prisma.user.findUnique({{ where: {{ id: userId }} }});\n"
        f"  if (row?.role !== 'admin') {NO}"
    )
    text = f"export async function DELETE(req: Request, {{ params }}: {{ params: {{ userId: string }} }}) {{\n  {check}\n  {WIPE}\n}}\n"  # noqa: E501
    files = {"package.json": NEXT, "app/api/admin/[userId]/route.ts": text}
    found, opens = answers(Repo(Path(), files))
    assert found == ["admin-check-can-be-faked"]
    assert opens is not Opens.CERTAIN


@pytest.mark.parametrize(
    "action",
    ["resetEverything()", "userService.removeAll()", "boats.deleteAll()"],
)
def test_an_action_of_a_helper_before_the_check(action):
    guard = f"export async function requireAdmin() {{\n  const s = await auth();\n  {ROLE} throw new Error('no');\n}}\n"  # noqa: E501
    found, opens = answers(app(f"await {action};\n  await requireAdmin();", guard))
    assert found == ["admin-check-unclear"]
    assert opens is Opens.UNSURE


def test_a_middleware_that_lets_the_admin_in():
    code = (
        "const app = express();\nconst onlyBoss = async (req, res, next) => {\n"
        "  const user = await storage.getUser(req.session.userId);\n"
        "  if (user && user.isAdmin) {\n    next();\n  } else {\n    res.status(403).end();\n  }\n"
        "};\napp.get('/api/admin/users', onlyBoss, async (req, res) => {\n"
        "  res.json(await storage.getAllUsers());\n});\n"
    )
    files = {"package.json": '{"dependencies": {"express": "5.0.0"}}', "server.js": code}
    assert t01_admin.check(Repo(Path(), files)) == []


@pytest.mark.parametrize("condition", ["s && !s.user.isAdmin", "s?.user && !isAdmin(s)"])
def test_a_visitor_without_a_login_comes_past(condition):
    check = f"const s = await auth();\n  if ({condition}) {NO}"
    assert answers(app(f"{check}\n  {WIPE}"))[0] == ["admin-check-unclear"]
