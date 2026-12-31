# ruff: noqa: E501 (the code of the apps is easier to read on one line)
"""Doors of JavaScript apps: real answers for more kinds of logins, and a reason for each "not sure".

All apps here are invented. A wrong "certain" or "account" is the worst mistake, so most cases come
with a look-alike that must not count as a check.
"""

import time
from pathlib import Path

import pytest

from breaksec.doors import javascript
from breaksec.doors._door import Opens, Reason
from breaksec.doors._js_address import Reader
from breaksec.models import Repo

EVERYONE, ACCOUNT, CERTAIN, UNSURE = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE
JWT = "import jwt from 'jsonwebtoken';\n"
VERIFY = """  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Sign in' });
  try { req.keeper = jwt.verify(token, process.env.JWT_SECRET); } catch { return res.status(401).end(); }
  next();
"""
LIST = "(req, res) => res.json(prisma.crate.findMany())"


def package(name):
    return {"package.json": f'{{"dependencies": {{"{name}": "5.0.0"}}}}'}


def gate(body, before=""):
    """An Express app with one route behind this middleware"""
    return guarded(before + "export async function gate(req, res, next) {\n" + body + "}\n")


def guarded(code, use="gate"):
    name = use.partition("(")[0]
    app = (
        f"import express from 'express';\nimport {{ {name} }} from './gate';\n"
        f"const app = express();\napp.get('/crates/:id', {use}, {LIST});\n"
    )
    return {**package("express"), "src/gate.ts": JWT + code, "src/app.ts": app}


def express(code, **files):
    others = {f"src/{name}.ts": text for name, text in files.items()}
    start = "import express from 'express';\n" + JWT + "const app = express();\n"
    return {**package("express"), "src/app.ts": start + code, **others}


def handler(code, lib="", before=""):
    """A Next.js route, GET /api/crates/[id], that may use a file of its own"""
    code = f"{before}export async function GET(req, {{ params }}) {{\n{code}"
    code += "  return Response.json(await prisma.crate.findMany());\n}\n"
    return {**package("next"), "app/api/crates/[id]/route.ts": code, "lib/s.ts": lib}


def doors(files):
    return {door.name: door for door in javascript.check(Repo(Path(), files))}


def only(files):
    (door,) = doors(files).values()
    return door


def answers(files):
    return {name: door.opens for name, door in doors(files).items()}


# --- A second way in ---

FIND = "async function find(req) { try { return jwt.verify(req.cookies.t, KEY); } catch { return null; } }\n"
SESSION = """import { cookies } from 'next/headers';
export async function findKeeper() {
  const raw = (await cookies()).get('crew')?.value;
  if (!raw) return null;
  const { payload } = await jwtVerify(raw, KEY);
  return payload;
}
"""
DEMO = "  if (process.env.DEMO === '1') return { id: 'demo', role: 'captain' };\n"
DEMO_SESSION = SESSION.replace("  const raw", DEMO + "  const raw", 1)
USE = "import { findKeeper } from '@/lib/s';\n"
KEEPER = "  const me = await findKeeper();\n"
NO_401 = "  if (!me) return new Response('', { status: 401 });\n"
ROUTE = "app/api/crates/[id]/route.ts"


@pytest.mark.parametrize(
    "files, otherwise, path, line",
    [
        (gate("  if (process.env.AUTH_OFF === 'true') { req.keeper = { id: 1 }; return next(); }\n"
              + VERIFY), ACCOUNT, "src/gate.ts", 3),
        (gate("  if (process.env.NODE_ENV !== 'production' && req.headers['x-dev']) {\n"
              "    req.user = { id: req.headers['x-dev'] }; return next();\n  }\n" + VERIFY),
         ACCOUNT, "src/gate.ts", 4),
        (gate("  if (process.env.DEMO) {\n    req.user = { id: 'demo' };\n  } else {\n"
              "    try { req.user = jwt.verify(req.cookies.t, KEY); }\n"
              "    catch { return res.status(401).end(); }\n  }\n"
              "  if (!req.user) return res.status(401).end();\n  next();\n"),
         ACCOUNT, "src/gate.ts", 4),
        (gate("  let user = await find(req);\n"
              "  if (!user && process.env.DEMO) user = { id: 'demo', role: 'viewer' };\n"
              "  if (!user) return res.status(401).end();\n  next();\n", FIND),
         ACCOUNT, "src/gate.ts", 5),
        (gate("  const user = (await find(req)) ?? GUEST;\n"
              "  if (!user) return res.status(401).end();\n  next();\n",
              FIND + "const GUEST = { id: 'guest', role: 'viewer' };\n"),
         ACCOUNT, "src/gate.ts", 5),
        (gate("  if (req.cookies.guest_id) {\n    req.user = { id: req.cookies.guest_id, guest: true };\n"
              "    return next();\n  }\n" + VERIFY), ACCOUNT, "src/gate.ts", 4),
        (gate("  const token = req.headers.authorization?.split(' ')[1];\n"
              "  if (token === 'dev-token') { req.user = { id: 1 }; return next(); }\n"
              "  try { req.user = jwt.verify(token, KEY); } catch { return res.status(401).end(); }\n"
              "  next();\n"), ACCOUNT, "src/gate.ts", 4),
        (gate("  if (process.env.HOOK_KEY && req.get('x-key') !== process.env.HOOK_KEY)\n"
              "    return res.status(401).end();\n  next();\n"), CERTAIN, "src/gate.ts", 3),
        (gate("  if (req.get('x-key') !== (process.env.HOOK_KEY || 'changeme')) return res.sendStatus(401);\n"
              "  next();\n"), CERTAIN, "src/gate.ts", 3),
        (handler(KEEPER + NO_401, DEMO_SESSION, USE), ACCOUNT, "lib/s.ts", 3),
        (handler(KEEPER + "  if (me?.role !== 'captain') return new Response('', { status: 403 });\n",
                 DEMO_SESSION, USE), CERTAIN, "lib/s.ts", 3),
        (handler("  const me = await auth();\n"
                 "  if (!me && !DEMO) return new Response('', { status: 401 });\n",
                 before="const DEMO = process.env.DEMO === '1';\n"), ACCOUNT, ROUTE, 4),
    ],
)  # fmt: skip
def test_a_second_way_in_is_never_hidden(files, otherwise, path, line):
    door = only(files)
    assert (door.opens, door.at_least, door.otherwise) == (UNSURE, EVERYONE, otherwise)
    assert (door.why[0].reason, door.why[0].path, door.why[0].line) == (Reason.WAY_IN, path, line)


@pytest.mark.parametrize(
    "body, line",
    [
        ("  if (process.env.DEV) {\n    log(1);\n    if (req.query.as) return next();\n  }\n", 5),
        ("  if (req.headers.authorization) {\n    log(1);\n  } else {\n"
         "    if (req.query.as) return next();\n  }\n", 6),
        ("  for (const p of LIST) { if (p) return next(); }\n", 3),
        ("  switch (process.env.MODE) {\n    case 'dev': return next();\n  }\n", 4),
        ("  if (process.env.DEV) {\n    log(1);\n    next();\n    return;\n  }\n", 3),
        ("  try { if (await legacy(req)) return next(); } catch {}\n", 3),
    ],
    ids=["if in if", "else", "loop", "switch", "without return", "try"],
)  # fmt: skip
def test_a_way_in_inside_other_brackets(body, line):
    door = only(gate(body + VERIFY))
    assert (door.opens, door.at_least, door.otherwise) == (UNSURE, EVERYONE, ACCOUNT)
    assert (door.why[0].reason, door.why[0].line) == (Reason.WAY_IN, line)


def test_an_else_for_those_who_are_signed_in():
    code = "  if (!req.user) {\n    res.sendStatus(401);\n  } else {\n    next();\n  }\n"
    nested = """  if (req.cookies.t) {
    const user = jwt.verify(req.cookies.t, KEY);
    if (user) { req.user = user; return next(); }
  }
  return res.sendStatus(401);
"""
    assert only(gate(code)).opens is ACCOUNT
    assert only(gate(nested)).opens is ACCOUNT


@pytest.mark.parametrize(
    "early, opens",
    [
        ("  if (req.headers.get('x-a')) return Response.json(await prisma.crate.findMany());\n", UNSURE),
        ("  if (process.env.DEV) {\n    const all = await prisma.crate.findMany();\n"
         "    return Response.json(all);\n  }\n", UNSURE),
        # Look-alikes: no data, and a check of its own
        ("  if (!process.env.KEY) return new Response('', { status: 500 });\n", ACCOUNT),
        ("  if (req.headers.get('x-a')) {\n    await requireAdmin();\n"
         "    return Response.json(await prisma.crate.findMany());\n  }\n", ACCOUNT),
    ],
)  # fmt: skip
def test_data_that_is_sent_before_the_login(early, opens):
    door = only(handler(early + KEEPER + NO_401, SESSION, USE))
    assert door.opens is opens
    if opens is UNSURE:
        assert (door.otherwise, door.why[0].reason) == (ACCOUNT, Reason.WAY_IN)


def test_a_way_in_through_a_setting_in_another_file():
    files = gate(
        "  if (config.guestMode) return next();\n" + VERIFY, "import { config } from './config';\n"
    )
    files["src/config.ts"] = "export const config = { guestMode: process.env.GUESTS === '1' };\n"
    door = only(files)
    assert (door.opens, door.otherwise, door.why[0].reason) == (UNSURE, ACCOUNT, Reason.WAY_IN)


def test_the_same_logins_without_a_way_in():
    assert only(gate(VERIFY)).opens is ACCOUNT
    assert only(handler(KEEPER + NO_401, SESSION, USE)).opens is ACCOUNT


# --- Look-alikes: these prove nothing ---

CHECK = """export async function check(role) {
  const session = await auth();
  if (session?.user.role !== role) throw new Error('403');
}
"""
CHECK_OBJECT = """export async function check(role) {
  const session = await auth();
  if (!session) return { error: new Response('', { status: 401 }) };
  if (session.user.role !== role) return { error: new Response('', { status: 403 }) };
  return { session };
}
"""
IS_CAPTAIN = """export async function isCaptain() {
  const s = await auth();
  return s?.user.role === 'captain';
}
"""
IMPORT_CHECK = "import { check } from '@/lib/s';\n"
IMPORT_CAPTAIN = "import { isCaptain } from '@/lib/s';\n"
NO_CAPTAIN = "  if (!{}isCaptain(){}) return new Response('', {{ status: 403 }});\n"


@pytest.mark.parametrize(
    "files, reason, line",
    [
        (gate(VERIFY.replace("jwt.verify", "jwt.decode")), Reason.UNCHECKED, 5),
        (gate(VERIFY.replace("catch { return res.status(401).end(); }", "catch {}")),
         Reason.UNCHECKED, 3),
        (gate("  req.user = jwt.decode(req.cookies.t);\n"
              "  if (!req.user) return res.status(401).end();\n  next();\n"), Reason.UNCHECKED, 3),
        (gate("  req.user = jwt.decode(req.cookies.t);\n"
              "  if (req.user.role !== 'captain') return res.status(403).end();\n  next();\n"),
         Reason.UNCHECKED, 3),
        (gate("  jwt.verify(req.cookies.t, KEY, (err, decoded) => {\n    req.user = decoded;\n"
              "    next();\n  });\n"), Reason.UNCHECKED, 3),
        (gate("  const user = JSON.parse(atob(req.headers.authorization.split('.')[1]));\n"
              "  if (!user) return res.status(401).end();\n  req.user = user;\n  next();\n"),
         Reason.UNCHECKED, 5),
        (gate(VERIFY.replace("JWT_SECRET)", "JWT_SECRET, { algorithms: ['none'] })")), Reason.UNCHECKED, 3),
        # keys that everybody can know
        (gate("  if (req.get('x-key') !== process.env.VITE_KEY) return res.sendStatus(401);\n  next();\n"),
         Reason.UNCHECKED, 3),
        (gate("  if (!req.user) res.status(401).end();\n  next();\n"), Reason.CHECK, 3),
        (handler("  check('captain');\n", CHECK, IMPORT_CHECK), Reason.CHECK, 3),
        (handler("  try { await check('captain'); } catch (e) { console.log(e); }\n", CHECK,
                 IMPORT_CHECK), Reason.CHECK, 3),
    ],
)  # fmt: skip
def test_a_check_that_does_not_work_is_not_a_login(files, reason, line):
    door = only(files)
    assert (door.opens, door.at_least, door.otherwise) == (UNSURE, EVERYONE, None)
    assert (door.why[0].reason, door.why[0].line) == (reason, line)


@pytest.mark.parametrize(
    "files",
    [
        handler("  const { error } = await check('captain');\n", CHECK_OBJECT, IMPORT_CHECK),
        gate("  if (!req.user) { next(); return; }\n  next();\n"),
        # without await: a promise is always true
        handler(NO_CAPTAIN.format("", ""), IS_CAPTAIN, IMPORT_CAPTAIN),
        gate("  try { req.user = jwt.verify(req.cookies.t, KEY); return next(); }\n"
             "  catch { return next(); }\n"),
        gate("  try { req.user = jwt.verify(req.cookies.t, KEY); }\n"
             "  catch (e) { console.log(e); } finally { next(); }\n"),
        gate("  const token = req.headers.authorization;\n  if (!token) return next();\n"
             "  try { req.user = jwt.verify(token, KEY); } catch { return res.status(401).end(); }\n"
             "  next();\n"),
        guarded("import passport from 'passport';\n"
                "export const gate = passport.authenticate(['jwt', 'anonymous']);\n"),
    ],
)  # fmt: skip
def test_a_check_that_stops_nobody(files):
    assert only(files).opens is EVERYONE


@pytest.mark.parametrize(
    "files, opens",
    [
        (handler("  const { error } = await check('captain');\n  if (error) return error;\n",
                 CHECK_OBJECT, IMPORT_CHECK), CERTAIN),
        (handler("  await check('captain');\n", CHECK, IMPORT_CHECK), CERTAIN),
        (handler(NO_CAPTAIN.format("(await ", ")"), IS_CAPTAIN, IMPORT_CAPTAIN), CERTAIN),
        # an answer that is caught is still an answer, if somebody looks at it
        (handler(KEEPER.replace("()", "().catch(() => null)")
                 + "  if (me?.role !== 'captain') return new Response('', { status: 403 });\n",
                 SESSION, USE), CERTAIN),
        (gate("  jwt.verify(req.cookies.t, KEY, (err, decoded) => {\n"
              "    if (err) return res.status(403).end();\n    req.user = decoded;\n    next();\n"
              "  });\n"), ACCOUNT),
    ],
)  # fmt: skip
def test_the_same_checks_done_right(files, opens):
    assert only(files).opens is opens


def test_a_cookie_that_is_only_there_is_no_login():
    door = only(gate("  if (!req.cookies.crew) return res.status(401).end();\n  next();\n"))
    assert (door.opens, door.at_least, door.why[0].line) == (UNSURE, EVERYONE, 3)


# --- Logins that BREAK understands ---

HMAC = """function read(cookie) {
  const [id, mac] = cookie.split('.');
  const good = crypto.createHmac('sha256', process.env.SECRET).update(id).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(good))) return null;
  return id;
}
"""
SERVICE = """export class Desk {
  async fromRequest(req) {
    if (!req.cookies.t) return null;
    try { return jwt.verify(req.cookies.t, KEY); } catch { return null; }
  }
}
"""


@pytest.mark.parametrize(
    "files, opens",
    [
        (gate("  const row = await prisma.session.findUnique({ where: { token: req.cookies.sid } });\n"
              "  if (!row || row.expiresAt < new Date()) return res.status(401).end();\n  next();\n"),
         ACCOUNT),
        (gate("  const raw = await redis.get(`sess:${req.cookies.sid}`);\n"
              "  if (!raw) return res.status(401).end();\n  next();\n"), ACCOUNT),
        (gate("  const id = read(req.cookies.crew);\n  if (!id) return res.sendStatus(401);\n"
              "  next();\n", HMAC), ACCOUNT),
        ({**gate("  const user = await desk.fromRequest(req);\n"
                 "  if (!user) return res.status(401).end();\n  next();\n",
                 "import { Desk } from './desk';\nconst desk = new Desk();\n"),
          "src/desk.ts": JWT + SERVICE}, ACCOUNT),
        (gate("  if (req.get('x-key') !== process.env.HOOK_KEY) return res.status(401).end();\n"
              "  next();\n"), CERTAIN),
        (gate(VERIFY.replace("  next();", "  if (!req.keeper.isWarden) return res.sendStatus(403);\n"
                                          "  next();")), CERTAIN),
    ],
)  # fmt: skip
def test_more_kinds_of_logins(files, opens):
    assert only(files).opens is opens


def test_a_signed_message_is_no_login():
    """The sender of a webhook knows the secret. That is more than an account."""
    code = """  const raw = await req.text();
  const good = crypto.createHmac('sha256', process.env.HOOK_SECRET).update(raw).digest('hex');
  const given = Buffer.from(req.headers.get('x-signature') ?? '');
  if (!crypto.timingSafeEqual(Buffer.from(good), given)) return new Response('', { status: 401 });
  const userId = JSON.parse(raw).user_id;
"""
    assert only(handler(code)).opens is CERTAIN


# --- Roles ---

RANKED = """const RANK = { deckhand: 0, mate: 1, captain: 2 };
export const needs = (min) => (req, res, next) => {
  if (!req.user || RANK[req.user.role] < RANK[min]) return res.status(403).end();
  next();
};
"""
RIGHTS = """const RIGHTS = { deckhand: ['read'], captain: ['read', 'sink'] };
export const can = (right) => (req, res, next) => {
  if (!req.user) return res.sendStatus(401);
  if (!RIGHTS[req.user.role]?.includes(right)) return res.sendStatus(403);
  next();
};
"""
ONLY = """export const only = (...allowed) => (req, res, next) =>
  allowed.includes(req.user?.role) ? next() : res.sendStatus(403);
"""


@pytest.mark.parametrize(
    "code, use, opens",
    [
        (RANKED, "needs('captain')", CERTAIN),
        (RANKED, "needs('deckhand')", ACCOUNT),  # everybody has the lowest rank
        (RIGHTS, "can('sink')", CERTAIN),
        (RIGHTS, "can('read')", ACCOUNT),
        (ONLY, "only('captain')", CERTAIN),
        (ONLY, "only('captain', 'customer')", ACCOUNT),
    ],
)
def test_what_a_role_means_depends_on_the_call(code, use, opens):
    assert only(guarded(code, use)).opens is opens


def test_roles_with_a_name():
    roles = "export enum Role { CAPTAIN = 'captain', CUSTOMER = 'customer' }\n"
    code = f"import {{ Role }} from './roles';\n{ONLY.replace('export ', '')}"
    code += f"app.get('/crates', only(Role.CAPTAIN), {LIST});\n"
    code += f"app.get('/mine', only(Role.CUSTOMER, Role.CAPTAIN), {LIST});\n"
    assert answers(express(code, roles=roles)) == {"GET /crates": CERTAIN, "GET /mine": ACCOUNT}


def test_a_role_from_the_body_is_no_role():
    code = """  const { userId } = await req.json();
  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user || user.role !== 'admin') return new Response('', { status: 403 });
"""
    door = only(handler(code))
    assert (door.opens, door.at_least) == (UNSURE, EVERYONE)
    assert (door.why[0].reason, door.why[0].path) == (Reason.PERMISSION, ROUTE)


def test_a_role_that_everybody_gets_who_has_none():
    code = "  const role = req.user.role ?? 'captain';\n"
    code += "  if (role !== 'captain') return res.sendStatus(403);\n  next();\n"
    door = only(gate(code))
    assert (door.opens, door.why[0].reason, door.why[0].line) == (UNSURE, Reason.PERMISSION, 4)


def test_a_list_of_addresses_of_computers():
    door = only(
        gate("  if (!['10.0.0.1'].includes(req.ip)) return res.sendStatus(403);\n  next();\n")
    )
    assert (door.opens, door.why[0].reason) == (UNSURE, Reason.PERMISSION)


def test_guards_in_a_list():
    guards = """const signedIn = (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); };
const boss = (req, res, next) => { if (req.user.role !== 'boss') return res.sendStatus(403); next(); };
export const staff = [signedIn, boss];
"""
    code = "import { staff } from './guards';\n"
    code += f"app.get('/crates', ...staff, {LIST});\napp.get('/sheds', staff, {LIST});\n"
    assert set(answers(express(code, guards=guards)).values()) == {CERTAIN}


# --- Members of a team ---

SIGNED = """  const s = await auth();
  if (!s) return new Response('', { status: 401 });
"""
ROW = "  const row = await prisma.membership.findFirst({ where: { yardId: (await params).id, userId: s.user.id } });\n"
NO_ROW = "  if (!row) return new Response('', { status: 404 });\n"


@pytest.mark.parametrize(
    "code, opens",
    [
        (SIGNED + ROW + NO_ROW, CERTAIN),
        (SIGNED + ROW + "  if (!row && s.user.role !== 'admin') return new Response('', { status: 403 });\n",
         CERTAIN),
        (SIGNED + "  const yard = await prisma.yard.findUnique({ where: { id: (await params).id },"
                  " include: { members: true } });\n"
                  "  if (!yard.members.some((m) => m.userId === s.user.id))"
                  " return new Response('', { status: 404 });\n", CERTAIN),
        (SIGNED + "  const [row] = await db.select().from(yardMembers).where(and("
                  "eq(yardMembers.yardId, params.id), eq(yardMembers.userId, s.user.id)));\n" + NO_ROW,
         CERTAIN),
        # Look-alikes: nobody looks at the row, a list that is empty is "true" too, everybody is
        # in their own team, and this one keeps out who is a member already
        (SIGNED + ROW, ACCOUNT),
        (SIGNED + ROW.replace("findFirst", "findMany") + NO_ROW, ACCOUNT),
        (SIGNED + ROW.replace("(await params).id", "s.user.yardId") + NO_ROW, ACCOUNT),
        (SIGNED + ROW + "  if (row) return new Response('', { status: 409 });\n", ACCOUNT),
    ],
)  # fmt: skip
def test_members(code, opens):
    files = handler(code)
    files[ROUTE] = files[ROUTE].replace(
        "prisma.crate.findMany()", "prisma.crate.findMany({ where: { yardId: (await params).id } })"
    )
    assert only(files).opens is opens


def test_members_named_by_the_visitor():
    body = "  const { yardId, userId } = await req.json();\n"
    row = "  const row = await prisma.membership.findFirst({ where: { yardId, userId } });\n"
    door = only(handler(body + row + NO_ROW.replace("404", "403")))
    assert (door.opens, door.at_least) == (UNSURE, EVERYONE)


def test_a_list_of_members_from_the_body():
    code = """  const { yard } = await req.json();
  if (!yard.members.includes(s.user.id)) return new Response('', { status: 403 });
"""
    door = only(handler(SIGNED + code))
    assert (door.opens, door.at_least, door.why[0].line) == (UNSURE, ACCOUNT, 5)


# --- Middleware that looks at the address ---


def test_public_addresses_in_a_mounted_router():
    code = f"""const api = express.Router();
function gate(req, res, next) {{
  if (req.path === '/ping' || req.path.startsWith('/open')) return next();
  if (!req.user) return res.status(401).end();
  next();
}}
api.use(gate);
api.get('/ping', {LIST});
api.get('/open/list', {LIST});
api.get('/crates', {LIST});
app.use('/api', api);
"""
    found = answers(express(code))
    assert found == {
        "GET /api/ping": EVERYONE,
        "GET /api/open/list": EVERYONE,
        "GET /api/crates": ACCOUNT,
    }


def test_public_patterns():
    code = f"""const OPEN = [/^\\/ping$/, /^\\/docs/];
app.use((req, res, next) => {{
  if (OPEN.some((p) => p.test(req.path))) return next();
  if (!req.user) return res.status(401).end();
  next();
}});
app.get('/ping', {LIST});
app.get('/pings', {LIST});
app.get('/docs/a', {LIST});
app.get('/crates', {LIST});
"""
    assert answers(express(code)) == {
        "GET /ping": EVERYONE,
        "GET /pings": ACCOUNT,
        "GET /docs/a": EVERYONE,
        "GET /crates": ACCOUNT,
    }


def test_only_reading_is_public():
    code = f"""app.use((req, res, next) => {{
  if (req.method === 'GET') return next();
  if (!req.user) return res.status(401).end();
  next();
}});
app.get('/crates', {LIST});
app.post('/crates', {LIST});
"""
    assert answers(express(code)) == {"GET /crates": EVERYONE, "POST /crates": ACCOUNT}


def test_part_of_the_whole_address_can_be_chosen_by_the_visitor():
    """/crates/1?a=/open"""
    door = only(gate("  if (req.originalUrl.includes('/open')) return next();\n" + VERIFY))
    assert (door.opens, door.why[0].reason, door.why[0].line) == (UNSURE, Reason.ADDRESS, 3)


@pytest.mark.parametrize(
    "options, opens", [("{ optional: true }", EVERYONE), ("", ACCOUNT), ("{}", ACCOUNT)]
)
def test_options_of_a_guard(options, opens):
    guard = """export const need = (opts = {}) => (req, res, next) => {
  if (!req.cookies.t && opts.optional) return next();
  try { req.user = jwt.verify(req.cookies.t, KEY); } catch { return res.sendStatus(401); }
  next();
};
"""
    assert only(guarded(guard, f"need({options})")).opens is opens


@pytest.mark.parametrize(
    "pattern, url, answer",
    [
        (r"^\/status", "/status/now", True),
        (r"^\/status", "/statistics", False),
        (r"^\/(ping|docs)(\/.*)?$", "/docs/a/b", True),
        (r"^\/(ping|docs)(\/.*)?$", "/docsy", False),
        (r"\/open", "/crates/open", True),
        (r"^\/crates\/[^/]+$", "/crates/:id", True),
        (r"^\/crates\/\d+$", "/crates/:id", None),  # only if the id is a number
        (r"^\/:shop\/orders", "/crates", False),
        (r"^(?!\/admin)", "/crates", None),  # too difficult
        (r"(a", "/a", None),
        (r"a)", "/a", None),
        ("((((((a*)*)*)*)*)*)*$", "/" + "a" * 200 + "b", None),
    ],
)
def test_patterns_are_read_and_never_run(pattern, url, answer):
    assert Reader().fits(pattern, "", url) is answer


# --- In general ---


def test_every_unsure_door_of_the_example_apps_says_why():
    from breaksec.safety import load_repo

    root = Path(__file__).parents[1] / "breaker"
    apps = [path.parent for path in sorted(root.glob("blind*/**/package.json"))]
    assert apps
    unsure = 0
    for app in apps[::6]:
        repo = load_repo(app)
        for door in javascript.check(repo):
            if door.opens is not UNSURE:
                assert (door.at_least, door.why, door.otherwise) == (None, (), None)
                continue
            unsure += 1
            assert door.at_least and door.why, f"{app}: {door.name}"
            for why in door.why:
                assert why.path in repo.files
                assert 1 <= why.line <= repo.files[why.path].count("\n") + 1
    assert unsure


MANY = range(2_000)
CHOICES = "".join(f"  if (req.path === '/a{n}') return next();\n" for n in MANY)
PATTERNS = ", ".join(f"/^\\/a{n}(b*c*)*(d|e)*$/" for n in MANY)
TERNARIES = "DEMO ? GUEST : " * 5_000


@pytest.mark.parametrize(
    "code",
    [
        f"function gate(req, res, next) {{\n{CHOICES}{VERIFY}}}\napp.use(gate);\n",
        f"const OPEN = [{PATTERNS}];\napp.use((req, res, next) => {{\n"
        "  if (OPEN.some((p) => p.test(req.path))) return next();\n"
        "  if (!req.user) return res.sendStatus(401);\n  next();\n});\n",
        f"app.use((req, res, next) => {{\n  const user = {TERNARIES}null;\n"
        "  if (!user) return res.sendStatus(401);\n  next();\n});\n",
        "app.use((req, res, next) => {\n" + "  if (DEMO) req.user = GUEST;\n" * 5_000
        + "  if (!req.user) return res.sendStatus(401);\n  next();\n});\n",
        "app.use((req, res, next) => {\n  if (" + "/((" * 20_000 + ".test(req.path)) next();\n});\n",
    ],
    ids=["ifs", "patterns", "ternaries", "guests", "open brackets"],
)  # fmt: skip
def test_hostile_files_stay_quick(code):
    routes = "".join(f"app.get('/crates{n}/{'b' * 50}', {LIST});\n" for n in range(500))
    start = time.process_time()
    found = doors(express(code + routes))
    assert time.process_time() - start < 20
    assert len(found) == 500


def test_many_calls_with_other_words_stay_quick():
    routes = "".join(f"app.get('/c{n}', only('r{n}'), {LIST});\n" for n in MANY)
    start = time.process_time()
    found = answers(express(ONLY.replace("export ", "") + routes))
    assert time.process_time() - start < 20
    assert set(found.values()) <= {CERTAIN, UNSURE}
