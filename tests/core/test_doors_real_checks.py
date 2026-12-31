"""A check only counts if it stops the visitor before anything happens."""

import time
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


@pytest.mark.parametrize(
    "line",
    [
        "if (process.env.STRICT) await requireAdmin();",
        "process.env.STRICT && await requireAdmin();",
        "process.env.OPEN || await requireAdmin();",
        "process.env.STRICT ? await requireAdmin() : null;",
        "process.env.OPEN ? null : await requireAdmin();",
        "if (process.env.OPEN) log(); else await requireAdmin();",
        "process.env.STRICT && wrap(1, await requireAdmin());",
        "if (process.env.STRICT)\n    await requireAdmin();",
    ],
)
def test_a_check_that_only_runs_sometimes(line):
    assert route(f"{line}\n  {WIPE}") in (Opens.UNSURE, Opens.EVERYONE)


@pytest.mark.parametrize(
    "line",
    [
        "const boat = { id: await requireAdmin() };",
        "const x = a ? 1 : 2;\n  await requireAdmin();",
        "const x = req.a || req.b\n  await requireAdmin()",
        "const x = req?.a ?? '';\n  await requireAdmin();",
        "if (process.env.OPEN) log();\n  await requireAdmin();",
        "(await requireAdmin()) && log();",
    ],
)
def test_a_check_that_always_runs(line):
    assert route(f"{line}\n  {WIPE}") is C


MIDDLEWARE = (
    "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';\n"
    "const isProtectedRoute = createRouteMatcher(['/dashboard(.*)']);\n"
    "const isPublicRoute = createRouteMatcher(['/api/public']);\n"
    "export default clerkMiddleware(async (auth, req) => {\n  LINE\n});\n"
)


def opens(line, path):
    """What opens the door at this address behind this line of Clerk's middleware."""
    text = f"export async function DELETE(req) {{\n  {WIPE}\n  return Response.json({{}});\n}}\n"
    files = {
        "package.json": '{"dependencies": {"next": "16.0.0", "@clerk/nextjs": "6.0.0"}}',
        "middleware.ts": MIDDLEWARE.replace("LINE", line),
        f"app{path}/route.ts": text,
    }
    (found,) = javascript.check(Repo(Path(), files))
    return found.opens


@pytest.mark.parametrize(
    "line",
    [
        "if (isProtectedRoute(req)) await auth.protect();",
        "if (isProtectedRoute(req)) { await auth.protect(); }",
        "if (!isPublicRoute(req)) await auth.protect();",
        "isProtectedRoute(req) && (await auth.protect());",
        "if (isPublicRoute(req)) return; else await auth.protect();",
    ],
)
def test_a_condition_about_the_address_covers_only_its_addresses(line):
    inside = "/api/boats" if "isPublicRoute" in line else "/dashboard/boats"
    outside = "/api/public"
    assert opens(line, inside) is Opens.ACCOUNT
    assert opens(line, outside) is not Opens.ACCOUNT


def test_early_way_past_the_check():
    body = f"if (req.headers.get('x')) return prisma.user.deleteMany();\n  await requireAdmin();\n  {WIPE}"  # noqa: E501
    assert route(body) is not C


@pytest.mark.parametrize("origin", ["@/lib/missing", "./missing", "@acme/auth"])
def test_a_guard_of_this_project_that_is_not_found(origin):
    head = f"import {{ requireAdmin }} from '{origin}';\n"
    body = f"export async function DELETE(req) {{\n  await requireAdmin();\n  {WIPE}\n}}\n"
    files = {**NEXT, "app/api/boats/route.ts": head + body}
    files["packages/auth/package.json"] = '{"name": "@acme/auth"}'
    (found,) = javascript.check(Repo(Path(), files))
    assert found.opens is Opens.UNSURE


def test_a_middleware_of_this_project_that_is_not_found():
    assert express(WIPE, "import { requireAdmin } from './missing';\napp.use(requireAdmin);\n") is U


def test_a_well_known_package_is_known_by_name():
    head = "import { requireAuth } from '@clerk/express';\napp.use(requireAuth());\n"
    assert express(WIPE, head) is Opens.ACCOUNT


CATCHES = (
    "export async function requireAdmin() {{\n  try {{\n    {body}\n"
    "  }} catch (e) {{ console.error(e); return null; }}\n}}\n"
)
THROWS = (
    "const s = await auth();\n    if (s?.user?.role !== 'admin') throw new Error('no');\n"
    "    return s.user;"
)


@pytest.mark.parametrize("body", [THROWS, "return await verifyAdmin();"])
def test_an_answer_that_is_kept_but_never_looked_at(body):
    guard = {"lib/guard.ts": CATCHES.format(body=body)}
    ignored = route(f"const admin = await requireAdmin();\n  {WIPE}", **guard)
    assert ignored is U
    assert route(f"await requireAdmin();\n  {WIPE}", **guard) is U


def test_an_answer_that_is_looked_at():
    guard = {"lib/guard.ts": CATCHES.format(body=THROWS)}
    looks = "if (!admin) return new Response('', { status: 403 });"
    assert route(f"const admin = await requireAdmin();\n  {looks}\n  {WIPE}", **guard) is C


def test_an_answer_that_nobody_needs():
    """A guard that throws has stopped the visitor already."""
    assert route(f"const admin = await requireAdmin();\n  {WIPE}") is C


def test_a_column_with_the_same_name_is_not_a_look_at_the_answer():
    guard = {"lib/guard.ts": CATCHES.format(body=THROWS)}
    keeps = "const user = await requireAdmin();\n  "
    assert route(keeps + "await prisma.user.deleteMany();", **guard) is U
    assert route(keeps + f"log({{ ...user }});\n  {WIPE}", **guard) is C


@pytest.mark.parametrize(
    "start, tried",
    [
        ("let p = null;", "p = jwt.verify(cookies().get('t')?.value, process.env.S);"),
        ("const p = (await auth())?.user;", "await checkRateLimit(p);"),
    ],
)
def test_a_guard_that_refuses_after_a_harmless_try(start, tried):
    helper = (
        "export async function requireAdmin() {{\n  {start}\n"
        "  try {{ {tried} }} catch {{ {caught} }}\n  {then}\n}}\n"
    )
    refuses = "if (!p || p.role !== 'admin') throw new Error('no');"

    def opens(caught, then):
        text = helper.format(start=start, tried=tried, caught=caught, then=then)
        return route(f"await requireAdmin();\n  {WIPE}", **{"lib/guard.ts": text})

    assert opens("console.log(1);", refuses) is C
    assert opens("return null;", refuses) is U  # the refusal below is never reached
    assert opens("console.log(1);", "return p;") is not C


@pytest.mark.parametrize(
    "first, caught",
    [
        ("let p = null;", "p = jwt.decode(token);"),
        ("let p = null;", "p = jwtDecode(token);"),
        ("let p = JSON.parse(atob(token.split('.')[1]));", "console.log(1);"),
    ],
)
def test_a_token_that_is_read_without_the_check(first, caught):
    """A forged token fails in verify(), but its content is used all the same."""
    helper = (
        "export async function requireAdmin() {\n  const token = cookies().get('t')?.value;\n"
        f"  {first}\n  try {{ p = jwt.verify(token, process.env.S); }} catch {{ {caught} }}\n"
        "  if (!p || p.role !== 'admin') throw new Error('no');\n}\n"
    )
    assert route(f"await requireAdmin();\n  {WIPE}", **{"lib/guard.ts": helper}) is U


def test_a_helper_with_many_harmless_tries_stays_quick():
    tries = "try { verify(); } catch { x(); }\n" * 3_200
    helper = f"export async function requireAdmin() {{\n{tries}throw new Error('no');\n}}\n"
    began = time.process_time()
    route(f"await requireAdmin();\n  {WIPE}", **{"lib/guard.ts": helper})
    assert time.process_time() - began < 3


def test_many_calls_of_a_helper_with_many_tries_stay_quick():
    helper = (
        "try { if (!s) throw new Error('no'); await db.boat.delete({}); } catch (e) { log(e); }\n"
    )
    helper *= 800
    guard = {"lib/guard.ts": f"export async function requireAdmin() {{\n{helper}}}\n"}
    began = time.process_time()
    route("await requireAdmin();\n" * 800 + WIPE, **guard)
    assert time.process_time() - began < 6
