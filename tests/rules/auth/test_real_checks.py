"""Threat 1: a check only counts if it stops the visitor before anything happens."""

from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.models import Repo

WIPE = "await prisma.user.deleteMany();"
CHECK = "const s = await auth();\n  if (s?.user?.role !== 'admin')"
GUARD = (
    "export async function requireAdmin() {\n  const s = await auth();\n"
    "  if (s?.user?.role !== 'admin') throw new Error('Forbidden');\n}\n"
)


def found(body):
    """The findings for one admin route of Next.js with this code."""
    text = (
        "import { requireAdmin } from '@/lib/guard';\n"
        f"export async function DELETE(req) {{\n  {body}\n  return Response.json({{}});\n}}\n"
    )
    files = {
        "package.json": '{"dependencies": {"next": "16.0.0"}}',
        "lib/guard.ts": GUARD,
        "app/api/admin/users/route.ts": text,
    }
    return t01_admin.check(Repo(Path(), files))


@pytest.mark.parametrize(
    "body",
    [
        f"{CHECK} {{ res.status(403).json({{}}); }}\n  {WIPE}",
        f"{WIPE}\n  {CHECK} return new Response('', {{ status: 403 }});",
        f"{WIPE}\n  await requireAdmin();",
        f"try {{ await requireAdmin(); }} catch (e) {{ console.error(e); }}\n  {WIPE}",
        f"requireAdmin();\n  {WIPE}",
    ],
)
def test_check_that_does_not_stop(body):
    assert found(body)


@pytest.mark.parametrize(
    "body",
    [
        f"{CHECK} return new Response('', {{ status: 403 }});\n  {WIPE}",
        f"{CHECK} throw new Error('no');\n  {WIPE}",
        f"{CHECK} notFound();\n  {WIPE}",
        f"await requireAdmin();\n  {WIPE}",
        f"try {{\n    await requireAdmin();\n    {WIPE}\n  }} catch (e) {{ return new Response(); }}",  # noqa: E501
        f"const me = await auth();\n  await prisma.session.update({{ where: {{ userId: me.user.id }}, data: {{}} }});\n  await requireAdmin();\n  {WIPE}",  # noqa: E501
    ],
)
def test_check_that_stops(body):
    assert found(body) == []


def test_using_up_an_invite_and_then_checking_it():
    body = (
        "const { data: invite } = await db\n    .from('invites').delete()\n"
        "    .eq('token', req.token).maybeSingle();\n"
        "  if (!invite) return new Response('', { status: 403 });\n  await requireAdmin();"
    )
    assert found(body) == []


def test_deleting_and_then_checking():
    body = (
        "const boat = await prisma.boat.delete({ where: { id: 1 } });\n"
        "  if (!boat) return new Response('', { status: 404 });\n  await requireAdmin();"
    )
    assert found(body)


def test_a_guard_of_this_project_that_is_not_found():
    text = (
        "import { requireAdmin } from '@/lib/missing';\n"
        f"export async function DELETE(req) {{\n  await requireAdmin();\n  {WIPE}\n}}\n"
    )
    files = {"package.json": '{"dependencies": {"next": "16.0.0"}}', "app/api/admin/route.ts": text}
    assert [f.rule_id for f in t01_admin.check(Repo(Path(), files))] == [
        "breaksec.t01.admin-check-unclear"
    ]
