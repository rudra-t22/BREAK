"""Windows line endings (Git's default on Windows) must not change what BREAK answers."""

from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.doors import javascript
from breaksec.models import Repo

ROLE = "if (s?.user?.role !== 'admin')"
GUARDS = [
    # catches its own refusal, with and without doing something in the catch
    f"try {{\n    const s = await auth();\n    {ROLE} throw new Error('no');\n  }} catch (e) {{\n    console.error(e);\n  }}",  # noqa: E501
    f"try {{\n    const s = await auth();\n    {ROLE} throw new Error('no')\n  }} catch {{}}",
    f"const s = await auth()\n  {ROLE} throw new Error('no')",
    f"const s = await auth();\n  {ROLE}\n    throw new Error('no');",
    "const s = await auth()\n  isAdmin(s)\n  // nothing else",
]
USES = [
    "await requireAdmin();",
    "requireAdmin()",
    "if (process.env.ON)\n    await requireAdmin()",
    "try {\n    await requireAdmin()\n  } catch {}",
]


def answers(guard, use, end):
    files = {
        "package.json": '{"dependencies": {"next": "16.0.0"}}',
        "lib/guard.ts": f"export async function requireAdmin() {{\n  {guard}\n}}\n",
        "app/api/admin/users/route.ts": (
            "import { requireAdmin } from '@/lib/guard';\nexport async function DELETE() {\n"
            f"  {use}\n  await prisma.user.deleteMany()\n  return Response.json({{}});\n}}\n"
        ),
    }
    repo = Repo(Path(), {path: text.replace("\n", end) for path, text in files.items()})
    found = [(f.rule_id, f.path, f.line) for f in t01_admin.check(repo)]
    return found, [(d.name, d.opens, d.line) for d in javascript.check(repo)]


@pytest.mark.parametrize("use", USES)
@pytest.mark.parametrize("guard", GUARDS)
def test_same_answer_with_windows_line_endings(guard, use):
    assert answers(guard, use, "\r\n") == answers(guard, use, "\n")


ONE_LINE_GUARD = (
    "const app = express();\nconst onlyBoss = (req, res, next) =>\n"
    "  req.user?.role === 'boss-admin' ? next() : res.status(403).end();\n"
    "app.delete('/api/admin/users', onlyBoss, async (req, res) => {\n"
    "  await db.user.deleteMany();\n  res.end();\n});\n"
)


@pytest.mark.parametrize("trailing", ["", " ", "\r"], ids=["lf", "space", "crlf"])
def test_an_arrow_whose_answer_is_on_the_next_line(trailing):
    text = ONE_LINE_GUARD.replace("\n", f"{trailing}\n")
    files = {"package.json": '{"dependencies": {"express": "5.0.0"}}', "server.js": text}
    assert t01_admin.check(Repo(Path(), files)) == []
