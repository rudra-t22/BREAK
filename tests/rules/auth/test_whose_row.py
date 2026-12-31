"""Threat 1: a role from a row only counts if the visitor's own session chose the row."""

from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.models import Repo

NO = "return new Response('', { status: 403 });"
WIPE = "await prisma.boat.deleteMany();"


def found(text, path="app/api/admin/boats/route.ts"):
    files = {"package.json": '{"dependencies": {"next": "16.0.0"}}', path: text}
    return t01_admin.check(Repo(Path(), files))


def route(body):
    return found(f"export async function DELETE(req) {{\n  {body}\n  {WIPE}\n}}\n")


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
        row("const body = await req.json();", "id: body.userId"),
    ],
)
def test_a_row_that_the_caller_chooses(body):
    assert route(body)


@pytest.mark.parametrize(
    "body",
    [
        row("const session = await auth();", "id: session.user.id"),
        row("const token = req.cookies.get('sid')?.value;", "sessionToken: token"),
        f"const {{ email, password }} = await req.json();\n  const row = await prisma.user.findUnique({{ where: {{ email }} }});\n  if (!(await bcrypt.compare(password, row.hash))) {NO}\n  if (row.role !== 'ADMIN') {NO}",  # noqa: E501
    ],
)
def test_the_visitors_own_row(body):
    assert route(body) == []


HELPER = (
    "async function isAdmin(id) {\n  const row = await prisma.user.findUnique({ where: { id } });\n"
    "  return row?.role === 'ADMIN';\n}\n"
)


def test_a_helper_that_gets_what_the_caller_sent():
    body = f"const {{ adminId }} = await req.json();\n  if (!(await isAdmin(adminId))) {NO}"
    text = f"export async function DELETE(req) {{\n  {body}\n  {WIPE}\n}}\n{HELPER}"
    assert found(text)


def test_a_helper_that_gets_the_session():
    body = f"const session = await auth();\n  if (!(await isAdmin(session.user.id))) {NO}"
    text = f"export async function DELETE(req) {{\n  {body}\n  {WIPE}\n}}\n{HELPER}"
    assert found(text) == []


def test_an_argument_of_a_server_action():
    text = (
        "'use server';\nexport async function wipe(adminId: string) {\n"
        "  const row = await prisma.user.findUnique({ where: { id: adminId } });\n"
        f"  if (row?.role !== 'ADMIN') return;\n  {WIPE}\n}}\n"
    )
    assert found(text, "app/admin/actions.ts")
