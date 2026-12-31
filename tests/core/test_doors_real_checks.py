"""A check only counts if it stops the visitor before anything happens."""

from pathlib import Path

import pytest

from breaksec.doors import Opens, javascript
from breaksec.models import Repo

E, A, C, U = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE
NEXT = {"package.json": '{"dependencies": {"next": "16.0.0"}}'}
EXPRESS = {"package.json": '{"dependencies": {"express": "5.0.0"}}'}
GUARD = (
    "export async function requireAdmin() {\n  const session = await auth();\n"
    "  if (session?.user?.role !== 'admin') throw new Error('Forbidden');\n}\n"
)
WIPE = "await prisma.boat.deleteMany();"
ADMIN = "req.user?.role !== 'admin'"


def route(body, **more):
    """One Next.js route with this code, and the helper requireAdmin()."""
    text = (
        "import { requireAdmin } from '@/lib/guard';\n"
        f"export async function DELETE(req) {{\n  {body}\n  return Response.json({{}});\n}}\n"
    )
    files = {**NEXT, "lib/guard.ts": GUARD, "app/api/boats/route.ts": text, **more}
    found = {d.name: d for d in javascript.check(Repo(Path(), files))}
    return found["DELETE /api/boats"].opens


def express(body, before=""):
    code = (
        f"const express = require('express');\nconst app = express();\n{before}"
        f"app.delete('/boats', async (req, res, next) => {{\n  {body}\n}});\n"
    )
    files = {**EXPRESS, "index.js": code}
    (found,) = javascript.check(Repo(Path(), files))
    return found.opens


@pytest.mark.parametrize(
    "body",
    [
        f"if ({ADMIN}) {{ res.status(403).json({{ no: 1 }}); }}\n  {WIPE}\n  res.json({{}});",
        f"if ({ADMIN}) res.sendStatus(403);\n  {WIPE}",
        f"if ({ADMIN}) {{ next(new Error('no')); }}\n  {WIPE}",
        f"{WIPE}\n  if ({ADMIN}) return res.status(403).end();\n  res.json({{}});",
        f"try {{ if ({ADMIN}) throw new Error('no'); }} catch (e) {{ console.error(e); }}\n  {WIPE}",  # noqa: E501
    ],
)
def test_express_check_that_does_not_stop(body):
    assert express(body) in (U, E)


@pytest.mark.parametrize(
    "body",
    [
        f"if ({ADMIN}) return res.status(403).end();\n  {WIPE}\n  res.json({{}});",
        f"if ({ADMIN}) {{ res.status(403).end(); return; }}\n  {WIPE}",
        f"if ({ADMIN}) {{ return next(new Error('no')); }}\n  {WIPE}",
        f"if ({ADMIN}) throw new Error('no');\n  {WIPE}",
        f"if ({ADMIN}) {{ res.status(403).end(); }} else {{ {WIPE} res.json({{}}); }}",
        f"if ({ADMIN}) res.status(403).end();\n  else {{ {WIPE} }}",
        f"try {{\n    if ({ADMIN}) throw new Error('no');\n    {WIPE}\n  }} catch (e) {{ res.status(500).end(); }}",  # noqa: E501
        f"try {{ if ({ADMIN}) throw new Error('no'); }} catch (e) {{ return next(e); }}\n  {WIPE}",  # noqa: E501
        f"if ({ADMIN}) return res.status(403).end();\n  await prisma.auditLog.create({{ data: {{}} }});\n  {WIPE}",  # noqa: E501
        f"await prisma.session.update({{ where: {{ id: req.user.id }}, data: {{}} }});\n  if ({ADMIN}) return res.status(403).end();\n  {WIPE}",  # noqa: E501
    ],
)
def test_express_check_that_stops(body):
    assert express(body) is C


def test_middleware_that_answers_and_goes_on():
    guard = (
        "const only = (req, res, next) => {\n"
        f"  if ({ADMIN}) {{ res.status(403).end(); }}\n  next();\n}};\napp.use(only);\n"
    )
    assert express(f"{WIPE}", guard) in (U, E)


@pytest.mark.parametrize(
    "body",
    [
        f"{WIPE}\n  await requireAdmin();",
        f"try {{ await requireAdmin(); }} catch (e) {{ console.error(e); }}\n  {WIPE}",
        f"await requireAdmin().catch(() => null);\n  {WIPE}",
        f"requireAdmin();\n  {WIPE}",
    ],
)
def test_helper_that_does_not_stop(body):
    assert route(body) in (U, E)


@pytest.mark.parametrize(
    "body",
    [
        f"await requireAdmin();\n  {WIPE}",
        f"await Promise.all([requireAdmin(), req.json()]);\n  {WIPE}",
        f"try {{\n    await requireAdmin();\n    {WIPE}\n  }} catch (e) {{ return new Response('', {{ status: 500 }}); }}",  # noqa: E501
        f"try {{ await requireAdmin(); }} catch {{ redirect('/login'); }}\n  {WIPE}",
    ],
)
def test_helper_that_stops(body):
    assert route(body) is C


def test_helper_that_swallows_its_own_error():
    guard = (
        "export async function requireAdmin() {\n  try {\n    const s = await auth();\n"
        "    if (s?.user?.role !== 'admin') throw new Error('no');\n"
        "  } catch (e) { console.error(e); }\n}\n"
    )
    assert route(f"await requireAdmin();\n  {WIPE}", **{"lib/guard.ts": guard}) in (U, E)


def test_middleware_whose_catch_answers():
    guard = (
        "const only = async (req, res, next) => {\n  try {\n    await jwt.verify(req.token);\n"
        "  } catch {\n    res.status(401).end();\n  }\n};\napp.use(only);\n"
    )
    assert express(WIPE, guard) is A


def test_claiming_and_then_checking_is_in_time():
    body = (
        "const invite = await prisma.invite.delete({ where: { token: req.body.token } });\n"
        f"  if (!invite) return res.status(403).end();\n  if ({ADMIN}) return res.status(403).end();"  # noqa: E501
    )
    assert express(body) is C


def test_the_name_of_the_function_is_no_deletion():
    code = (
        "'use server';\nexport async function deleteBoat(id) {\n  await requireAdmin();\n"
        "  await prisma.boat.delete({ where: { id } });\n}\n"
    )
    code = code.replace(
        "'use server';\n", "'use server';\nimport { requireAdmin } from '@/lib/guard';\n"
    )
    files = {**NEXT, "app/actions.ts": code, "lib/guard.ts": GUARD}
    (found,) = javascript.check(Repo(Path(), files))
    assert found.opens is C


def test_a_check_on_what_a_call_gave_back():
    guard = (
        "const only = async (req, res, next) => {\n  try {\n"
        "    res.locals.uid = (await getAuth().verifyIdToken(req.headers.authorization)).uid;\n"
        "    next();\n  } catch {\n    res.status(401).end();\n  }\n};\napp.use(only);\n"
    )
    assert express(WIPE, guard) is Opens.ACCOUNT
