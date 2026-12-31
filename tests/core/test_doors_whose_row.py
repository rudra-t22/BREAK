"""`doors`: a role read from a row proves something only if the visitor's own session chose it."""

from pathlib import Path

import pytest

from breaksec.doors import Opens, javascript
from breaksec.models import Repo

NO = "return new Response('', { status: 403 });"
HEAD = (
    "import { auth } from '@/lib/auth';\n"
    "import { createClient } from '@/lib/supabase';\n"
    "import { cookies } from 'next/headers';\n"
)


def route(body):
    """What opens a DELETE of Next.js with this code."""
    text = f"{HEAD}export async function DELETE(req) {{\n  {body}\n  await prisma.boat.deleteMany();\n  return Response.json({{}});\n}}\n"  # noqa: E501
    files = {
        "package.json": '{"dependencies": {"next": "16.0.0"}}',
        "app/api/boats/route.ts": text,
    }
    (found,) = javascript.check(Repo(Path(), files))
    return found.opens


def row(start, where):
    return (
        f"{start}\n  const row = await prisma.user.findUnique({{ where: {{ {where} }} }});\n"
        f"  if (row?.role !== 'ADMIN') {NO}"
    )


@pytest.mark.parametrize(
    "body",
    [
        row("const { adminId } = await req.json();", "id: adminId"),
        row("const id = new URL(req.url).searchParams.get('id');", "id"),
        row("const email = req.headers.get('x-email');", "email"),
        row("const id = req.headers.get('x-user-id');", "id"),
        row("const userId = (await cookies()).get('userId')?.value;", "id: userId"),
        row("const body = await req.json();", "id: body.userId"),
    ],
)
def test_a_row_that_the_caller_chooses(body):
    assert route(body) is not Opens.CERTAIN


@pytest.mark.parametrize(
    "body",
    [
        row("const session = await auth();", "id: session.user.id"),
        row("const session = await auth();", "email: session.user.email"),
        row("const { userId } = await auth();", "clerkId: userId"),
        row("const token = (await cookies()).get('sid')?.value;", "sessionToken: token"),
        "const supabase = await createClient();\n  const { data: { user } } = await supabase.auth.getUser();\n"  # noqa: E501
        "  const { data: me } = await supabase.from('profiles').select('role').eq('id', user.id).single();\n"  # noqa: E501
        f"  if (me?.role !== 'admin') {NO}",
        "const supabase = await createClient();\n"
        "  const { data: me } = await supabase.from('profiles').select('role').single();\n"
        f"  if (me?.role !== 'admin') {NO}",
    ],
)
def test_the_visitors_own_row(body):
    assert route(body) is Opens.CERTAIN


ACTIONS = (
    "'use server';\n"
    "export async function wipe(PARAMS) {\n  CHECK\n  await prisma.boat.deleteMany();\n}\n"
)
HELPER = (
    "async function isAdmin(userId) {\n"
    "  const row = await prisma.user.findUnique({ where: { id: userId } });\n"
    "  return row?.role === 'ADMIN';\n}\n"
)


@pytest.mark.parametrize(
    ("params", "check"),
    [
        ("adminId: string", "const row = await prisma.user.findUnique({ where: { id: adminId } });\n  if (row?.role !== 'ADMIN') return;"),  # noqa: E501
        ("userId: string", "const row = await prisma.user.findUnique({ where: { id: userId } });\n  if (row?.role !== 'ADMIN') return;"),  # noqa: E501
        ("user: { role: string }", "if (user.role !== 'admin') throw new Error('no');"),
        ("userId: string", "if (!(await isAdmin(userId))) return;"),
        ("adminId: string", "if (!(await isAdmin(adminId))) return;"),
    ],
)  # fmt: skip
def test_an_argument_of_a_server_action(params, check):
    text = ACTIONS.replace("PARAMS", params).replace("CHECK", check) + HELPER
    files = {"package.json": '{"dependencies": {"next": "16.0.0"}}', "app/actions.ts": text}
    (found,) = javascript.check(Repo(Path(), files))
    assert found.opens is not Opens.CERTAIN
