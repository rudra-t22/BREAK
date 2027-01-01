"""Threat 8: a zod schema that lets a visitor choose "admin" is no protection, however it is written.

One line can hold several fields, and one field can have commas and colons of its own. A line with
"admin" in it was reported before several fields were read, so it always has to be.
"""

import time
from pathlib import Path

import pytest

from breaksec.checks.auth import t08_self_assigned_role
from breaksec.models import Label, Repo

UPDATE = "await db.user.update({ where: { id: me.id }, data: body });"


def reported(fields: str) -> bool:
    code = (
        f"const Body = z.object({{ {fields} }});\n"
        "export async function POST(req) {\n  const me = await currentUser();\n"
        f"  const body = Body.parse(await req.json());\n  {UPDATE}\n}}\n"
    )
    files = {"app/api/me/route.ts": code, "package.json": '{"dependencies": {"next": "15.5.0"}}'}
    found = t08_self_assigned_role.check(Repo(Path(), files))
    assert all(f.label is Label.DETECT_ONLY for f in found)
    return bool(found)


@pytest.mark.parametrize(
    "fields",
    [
        'role: z.enum({ Reader: "reader", Administrator: "admin" })',
        'role: z.enum(["user"]), level: z.enum(["admin"])',
        'accountType: z.enum(["basic", "admin"])',
        'name: z.string(), userType: z.enum(["basic", "superadmin"]), age: z.number()',
        'name: z.string(), kind: z.literal("admin").optional()',
        "kind: z.literal('staff')",
        'accountType: z.enum({ Basic: "basic", Extra: { deep: ["moderator"] } })',
        'role: z.literal("user").or(z.object({ x: z.string(), a: z.literal("admin") }))',
        'role: z.enum(roles, { message: "pick", hint: "admin" })',
        'role: z.enum(["user"]), note: z.string().default("admin")',
        "name: z.string(), role: z.string()",
        "name: z.string(), role: z.string(), kind: z.enum(['a', 'b'])",
        "role: z.enum(['user', 'owner'])",
        'name: z.string(), role: z.enum(["a,b", "x) y", "super"])',
        'role: z\n  .enum(["user"])',
        'name: z.string(),\n  role: z.enum([\n    "user",\n    "admin",\n  ]),\n  age: z.number()',
        'name: z.string(),\n  accountType: z.enum([\n    "user",\n    "admin",\n  ])',
    ],
)
def test_a_role_that_gives_rights_gets_through(fields: str) -> None:
    assert reported(fields)


@pytest.mark.parametrize(
    "fields",
    [
        'role: z.enum(["buyer", "seller"])',
        'name: z.string(), role: z.enum(["buyer", "seller"]), ownerId: z.string()',
        'role: z.enum({ Buyer: "buyer", Seller: "seller" }), age: z.number()',
        "name: z.string(), accountType: z.string()",
        'theme: z.enum(["light", "super-dark"]), stays: z.literal("owner-occupied")',
    ],
)
def test_harmless_roles_and_other_fields_are_fine(fields: str) -> None:
    assert not reported(fields)


@pytest.mark.parametrize("text", ["role: z.enum([", "role: z.enum(['a']), ", "a: z.enum((", "enum("])
def test_hostile_schemas_are_quick(text: str) -> None:
    start = time.perf_counter()
    reported(text * (200_000 // len(text)))
    assert time.perf_counter() - start < 2
