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

