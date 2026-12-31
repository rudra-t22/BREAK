# ruff: noqa: E501 (the code of the apps is easier to read on one line)
"""Doors of JavaScript apps: a condition, a list or an address that BREAK reads only in part.

If any part can't be read, the whole is "not sure". Each wrong answer here has a twin that is right.
"""

import time

import pytest
from test_doors_reasons_js import (
    JWT,
    LIST,
    NO_ROW,
    SIGNED,
    VERIFY,
    answers,
    doors,
    express,
    gate,
    guarded,
    handler,
    only,
    package,
)

from breaksec.doors._door import Opens, Reason

EVERYONE, ACCOUNT, CERTAIN, UNSURE = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE
LOGIN = "  if (!req.user) return res.sendStatus(401);\n  next();\n"

# --- A value from the settings is only a proof if it is a secret ---

STOP = "return res.sendStatus(403);\n  next();\n"
ALLOWED = "const ALLOWED = process.env.ALLOWED.split(',');\n"


@pytest.mark.parametrize(
    "sent",
    [
        "req.headers.origin",
        "req.get('Origin')",
        "req.headers['x-forwarded-for']",
        "req.headers.host",
        "req.headers['x-email']",
        "req.body.email",
        "req.query.name",
        "req.headers['user-agent']",
    ],
)
@pytest.mark.parametrize("many", [True, False])
def test_what_everybody_knows_is_no_secret(sent, many):
    line = f"!ALLOWED.includes({sent})" if many else f"{sent} !== process.env.ALLOWED_ONE"
    door = only(gate(f"  if ({line}) {STOP}", ALLOWED))
    assert (door.opens, door.at_least) == (UNSURE, EVERYONE)
    assert door.why


@pytest.mark.parametrize(
    "body",
    [
        f"  if (!ALLOWED.includes(req.get('x-api-key'))) {STOP}",
        f"  const key = req.headers['x-api-key'];\n  if (!ALLOWED.includes(key)) {STOP}",
        f"  if (req.headers['x-hook-secret'] !== process.env.HOOK_SECRET) {STOP}",
        f"  if (req.headers.authorization !== `Bearer ${{process.env.CRON_SECRET}}`) {STOP}",
        f"  if (req.query.token !== process.env.FEED_TOKEN) {STOP}",
    ],
)
def test_a_secret_from_the_settings(body):
    assert only(gate(body, ALLOWED)).opens is CERTAIN


@pytest.mark.parametrize(
    "made",
    [
        "(process.env.KEYS || 'dev').split(',')",
        "(process.env.KEYS ?? 'dev,test').split(',')",
        "process.env.KEYS ? process.env.KEYS.split(',') : ['dev']",
        "[process.env.KEY_ONE, 'dev']",
    ],
)
def test_a_spare_value_in_a_list_of_secrets(made):
    door = only(
        gate(f"  if (!KEYS.includes(req.get('x-api-key'))) {STOP}", f"const KEYS = {made};\n")
    )
    assert (door.opens, door.at_least, door.otherwise) == (UNSURE, EVERYONE, CERTAIN)
    assert door.why[0].reason is Reason.WAY_IN


def test_a_spare_value_in_brackets():
    line = "  const { HOOK_KEY%s } = process.env;\n  if (req.get('x-key') !== HOOK_KEY) " + STOP
    assert only(gate(line % " = 'dev'")).otherwise is CERTAIN
    assert only(gate(line % "")).opens is CERTAIN


@pytest.mark.parametrize(
    "spare", ["(process.env.KEYS || '').split(',')", "process.env.KEYS?.split(',') ?? []"]
)
def test_an_empty_spare_value(spare):
    door = only(
        gate(f"  if (!KEYS.includes(req.get('x-api-key'))) {STOP}", f"const KEYS = {spare};\n")
    )
    assert door.opens is CERTAIN


def test_the_email_of_somebody_who_is_signed_in():
    boss = "  if (!ADMINS.includes(s.user.email)) return new Response('', { status: 403 });\n"
    admins = "const ADMINS = process.env.ADMINS.split(',');\n"
    assert only(handler(SIGNED + boss, before=admins)).opens is CERTAIN


# --- The query is a part of req.url, and the visitor writes it ---


@pytest.mark.parametrize(
    "test",
    [
        r"/\/public\//.test(req.url)",
        r"req.originalUrl.match(/\/(login|register)/)",
        r"/\.(css|js|png)$/.test(req.url)",
        "req.url.indexOf('/public') > -1",
        "req.url.includes('/public')",
        "req.url.endsWith('/public')",
        r"OPEN.some((p) => p.test(req.url))",
        r"OPEN.some((p) => req.originalUrl.match(p))",
    ],
)
def test_a_rule_that_sees_the_query(test):
    door = only(
        gate(f"  if ({test}) return next();\n" + VERIFY, "const OPEN = [/\\/docs/, /^\\/x/];\n")
    )
    assert (door.opens, door.at_least, door.why[0].reason) == (UNSURE, EVERYONE, Reason.ADDRESS)


@pytest.mark.parametrize(
    "test",
    [
        r"/^\/public\//.test(req.url)",
        r"req.originalUrl.match(/^\/(login|register)/)",
        "req.url.startsWith('/public')",
        "req.url === '/public'",
        r"[/^\/docs/, /^\/x$/].some((p) => p.test(req.url))",
    ],
)
def test_a_rule_that_the_query_does_not_change(test):
    assert only(gate(f"  if ({test}) return next();\n" + VERIFY)).opens is ACCOUNT


@pytest.mark.parametrize(
    "test",
    [
        r"/\.(css|js|png)$/.test(req.path)",
        r"/\/public\//.test(req.path)",
        "req.path.includes('/public')",
    ],
)
def test_a_rule_for_a_part_of_the_address(test):
    """/crates/5.css may well open crate 5"""
    files = gate(f"  if ({test}) return next();\n" + VERIFY)
    assert only(files).opens is UNSURE
    files["src/app.ts"] = files["src/app.ts"].replace("/crates/:id", "/crates")
    assert only(files).opens is ACCOUNT


def middleware(
    rule, before="", then="if (!token) return NextResponse.redirect(new URL('/login', req.url));"
):
    """A Next.js app with a page /desk behind this middleware"""
    code = f"""import {{ NextResponse }} from 'next/server';
import {{ getToken }} from 'next-auth/jwt';
{before}
export async function middleware(req) {{
  {rule}
  const token = await getToken({{ req }});
  {then}
  return NextResponse.next();
}}
"""
    pages = {
        f"app/{name}/page.tsx": "export default async function P() { return <p>{await all()}</p>; }\n"
        for name in ("desk", "Open", "open")
    }
    return {**package("next"), "middleware.ts": code, **pages}


@pytest.mark.parametrize(
    "test",
    [
        r"/\/public/.test(req.url)",
        "req.url.includes('/public')",
        "req.nextUrl.pathname.replace('/en', '') === '/open'",
        "req.nextUrl.pathname.split('/')[1] === 'open'",
        "OPEN.some((p) => p.startsWith(req.nextUrl.pathname))",
        "HALF.includes(req.nextUrl.pathname)",
        "req.nextUrl.href.includes('/open')",
    ],
)
def test_the_same_in_nextjs(test):
    lists = "const OPEN = ['/open'];\nconst HALF = ['/open', ...MORE];"
    found = doors(middleware(f"if ({test}) return NextResponse.next();", lists))
    assert (found["/desk"].opens, found["/desk"].at_least) == (UNSURE, EVERYONE)


@pytest.mark.parametrize(
    "test",
    [
        "req.nextUrl.pathname === '/open'",
        "pathname.startsWith('/open')",
        "OPEN.includes(pathname)",
        "OPEN.some((p) => pathname === p || pathname.startsWith(`${p}/`))",
        "OPEN.some((p) => pathname.startsWith(p + '/') || pathname == p)",
        r"/^\/open(\/|$)/.test(url.pathname)",
        "new URL(req.url).pathname === '/open'",
        "isOpen(pathname)",
        "isOpen(req.nextUrl.pathname)",
    ],
)
def test_addresses_in_nextjs_that_are_read(test):
    rule = "const { pathname } = req.nextUrl;\n  const url = new URL(req.url);\n"
    rule += f"  if ({test}) return NextResponse.next();"
    lists = "const OPEN: string[] = ['/open'];\nconst isOpen = (p: string) => OPEN.includes(p);"
    found = answers(middleware(rule, lists))
    assert (found["/desk"], found["/open"], found["/Open"]) == (ACCOUNT, EVERYONE, ACCOUNT)


def test_middleware_that_only_runs_for_some_requests():
    """Whoever sends this header comes past the middleware"""
    files = middleware("")
    for more, opens in (
        ("", ACCOUNT),
        (", missing: [{ type: 'header', key: 'x-prefetch' }]", UNSURE),
    ):
        config = f"export const config = {{ matcher: [{{ source: '/desk'{more} }}] }};\n"
        found = doors({**files, "middleware.ts": files["middleware.ts"] + config})
        assert found["/desk"].opens is opens


def test_a_list_that_is_a_parameter():
    code = """const OPEN = ['/open'];
const gate = (OPEN) => (req, res, next) => {
  if (OPEN.includes(req.path)) return next();
  if (!req.user) return res.sendStatus(401);
  next();
};
app.use(gate(allOf(app)));
"""
    assert only(express(code + WIPE)).opens is UNSURE


# --- An address that is changed first, and lists that are only read in part ---

WIPE = "app.delete('/admin/wipe', (req, res) => res.json(prisma.crate.deleteMany()));\n"


@pytest.mark.parametrize(
    "test",
    [
        "req.path.replace('/api', '') === '/open'",
        "req.path.split('/')[1] === 'open'",
        "req.path.slice(1).startsWith('open')",
        "req.path.substring(4) === '/open'",
        "decodeURIComponent(req.path).startsWith('/open')",
        "req.path + '/' === '/open/'",
        "path.normalize(req.path) === '/open'",
        "short === '/open'",
        "OPEN.some((p) => p.startsWith(req.path))",
        "OPEN.some((p) => req.path.startsWith(p.slice(0, 4)))",
        "OPEN.find((p) => req.path.includes(p) || other(p))",
        "OPEN.every((p) => req.path !== p)",
        "['/open', ROUTES.wipe].includes(req.path)",
        "['/open', ...MORE].includes(req.path)",
        "HALF.has(req.path)",
        "GROWS.includes(req.path)",
        "UNKNOWN.includes(req.path)",
        "req.path.startsWith(BASE)",
        "`${req.method} ${req.path}` === 'GET /open'",
        "req.path.localeCompare('/open') === 0",
        "/^\\/(?!open)/.test(req.path)",
        "new RegExp(OPEN.join('|')).test(req.path)",
    ],
)
def test_an_address_that_is_read_in_part(test):
    lists = """const OPEN = ['/open'];
const HALF = new Set(['/open', process.env.EXTRA]);
const GROWS = ['/open'];
GROWS.push(extra);
"""
    code = f"""{lists}app.use((req, res, next) => {{
  const short = req.path.replace(/^\\/v1/, '');
  if ({test}) return next();
{LOGIN}}});
"""
    door = only(express(code + WIPE))
    assert (door.opens, door.at_least) == (UNSURE, EVERYONE), door
    assert door.why


@pytest.mark.parametrize(
    "test",
    [
        "req.path === '/open'",
        "'/open' === req.path",
        "['/open', '/ping'].includes(req.path)",
        "OPEN.includes(req.path)",
        "SET.has(req.path)",
        "OPEN.some((p) => req.path.startsWith(p))",
        "OPEN.some(p => req.path === p)",
        "OPEN.find((p: string) => req.path.startsWith(p + '/') || req.path === p)",
        "[/^\\/open/, /^\\/ping$/].some((p) => p.test(req.path))",
        "at === '/open' || at.startsWith('/open/')",
        "req.path.toLowerCase() === '/open'",
        "req.path === OPEN_ONE",
        "isOpen(req)",
        "isOpenPath(req.path)",
    ],
)
def test_an_address_that_is_read_completely(test):
    lists = """const OPEN = ['/open'];
const OPEN_ONE = '/open';
const SET = new Set(['/open', '/ping']);
const isOpen = (r) => OPEN.includes(r.path);
function isOpenPath(at) { return OPEN.some((p) => at.startsWith(p)); }
"""
    code = f"""{lists}app.use((req, res, next) => {{
  const at = req.path;
  if ({test}) return next();
{LOGIN}}});
app.get('/open', {LIST});
"""
    found = answers(express(code + WIPE))
    if test == "isOpen(req)":  # BREAK doesn't follow the whole request into a helper
        assert found["DELETE /admin/wipe"] in (ACCOUNT, UNSURE)
    else:
        assert found == {"GET /open": EVERYONE, "DELETE /admin/wipe": ACCOUNT}


# --- Express opens /API/Admin too ---

BOSS = "const boss = (req, res, next) => { if (req.user?.role !== 'boss') return res.sendStatus(403); next(); };\n"


@pytest.mark.parametrize(
    "rule",
    [
        "if (req.path.startsWith('/admin')) return boss(req, res, next);\n  next();",
        "if (!req.path.startsWith('/admin')) return next();\n  return boss(req, res, next);",
        "if (req.path === '/admin/wipe') return boss(req, res, next);\n  next();",
        "if (req.path !== '/admin/wipe') return next();\n  return boss(req, res, next);",
        "if (/^\\/admin/.test(req.path)) return boss(req, res, next);\n  next();",
        "if (['/admin/wipe'].includes(req.path)) return boss(req, res, next);\n  next();",
    ],
)
def test_express_ignores_upper_and_lower_case(rule):
    use = f"app.use((req, res, next) => {{\n  {rule}\n}});\n"
    door = only(express(BOSS + use + WIPE))
    assert (door.opens, door.at_least, door.why[0].reason) == (UNSURE, EVERYONE, Reason.ADDRESS)


@pytest.mark.parametrize(
    "rule",
    [
        "app.use('/admin', boss);",
        "app.use((req, res, next) => {\n  if (!req.path.toLowerCase().startsWith('/admin')) return next();\n  return boss(req, res, next);\n});",
        "app.use((req, res, next) => {\n  if (!/^\\/admin/i.test(req.path)) return next();\n  return boss(req, res, next);\n});",
    ],
)
def test_rules_for_express_that_hold(rule):
    assert only(express(BOSS + rule + "\n" + WIPE)).opens is CERTAIN


def test_who_writes_the_address_differently_only_misses_the_open_way():
    """/LOGIN asks for a login, and /login doesn't"""
    code = f"app.use((req, res, next) => {{\n  if (req.path === '/login') return next();\n{LOGIN}}});\n"
    found = answers(express(code + f"app.post('/login', {LIST});\napp.get('/Login/x', {LIST});\n"))
    assert found == {"POST /login": EVERYONE, "GET /Login/x": ACCOUNT}


HONO = """import {{ Hono }} from 'hono';
const app = new Hono();
app.use('*', async (c, next) => {{
  if (!{test}.startsWith('/admin')) return next();
  const session = await auth();
  if (!session) return c.json({{}}, 401);
  await next();
}});
app.get('/admin/crates', async (c) => c.json(await prisma.crate.findMany()));
"""
FASTIFY = """import Fastify from 'fastify';
const app = Fastify();
app.addHook('onRequest', async (request, reply) => {{
  if (!{test}.startsWith('/admin')) return;
  await request.jwtVerify();
}});
app.get('/admin/crates', async () => prisma.crate.findMany());
"""


@pytest.mark.parametrize(
    "server, code, test, opens",
    [
        ("hono", HONO, "c.req.path", ACCOUNT),
        ("hono", HONO, "c.req.url", UNSURE),  # with https://... in front
        ("hono", HONO, "new URL(c.req.url).pathname", UNSURE),  # /%61dmin
        ("fastify", FASTIFY, "request.url", UNSURE),  # /%61dmin opens /admin
    ],
)
def test_other_servers(server, code, test, opens):
    files = {**package(server), "src/app.ts": code.format(test=test)}
    assert only(files).opens is opens


# --- Our own getUser() ---

OWN = """import { cookies } from 'next/headers';
export async function getUser(%s) {
  const raw = (await cookies()).get('keeper')?.value;
  %s
}
"""


@pytest.mark.parametrize(
    "made, call",
    [
        ("return raw ? JSON.parse(raw) : null;", "getUser()"),
        ("if (!raw) return null;\n  return JSON.parse(atob(raw));", "getUser()"),
        ("return raw ? { id: raw } : null;", "getUser()"),
        ("return raw;", "getUser()"),
        ("if (!raw) return null;\n  return jwt.decode(raw);", "getUser()"),
        ("return raw ? JSON.parse(raw) : null;", "getUser(req)"),
        ("return raw ? JSON.parse(raw) : null;", "lib.getUser()"),
    ],
)
@pytest.mark.parametrize("role", [True, False])
def test_our_own_get_user(made, call, role):
    use = (
        "import * as lib from '@/lib/s';\n"
        if "lib." in call
        else "import { getUser } from '@/lib/s';\n"
    )
    test = "me?.role !== 'boss'" if role else "!me"
    code = (
        f"  const me = await {call};\n  if ({test}) return new Response('', {{ status: 401 }});\n"
    )
    door = only(handler(code, JWT + OWN % ("", made), use))
    assert (door.opens, door.at_least) == (UNSURE, EVERYONE)


@pytest.mark.parametrize(
    "made",
    [
        "try { return jwt.verify(raw, process.env.JWT_SECRET); } catch { return null; }",
        "if (!raw) return null;\n  const { payload } = await jwtVerify(raw, KEY);\n  return payload;",
        "return prisma.session.findUnique({ where: { token: raw }, include: { user: true } });",
    ],
)
def test_our_own_get_user_with_a_check(made):
    code = "  const me = await getUser();\n  if (!me) return new Response('', { status: 401 });\n"
    use = "import { getUser } from '@/lib/s';\n"
    assert only(handler(code, JWT + OWN % ("", made), use)).opens is ACCOUNT


@pytest.mark.parametrize(
    "made, opens",
    [
        ("const user = await getUser().catch(() => DEMO_USER);", UNSURE),
        (
            "const user = await requireUser(req).catch((e) => ({ id: 'demo', role: 'boss' }));",
            UNSURE,
        ),
        ("let user = await getUser();\n  user ??= GUEST;", UNSURE),
        ("let user = await getUser();\n  user ||= { id: 1, name: 'x' };", UNSURE),
        ("const user = await getUser().catch(() => null);", ACCOUNT),
        ("let user = await getUser();\n  user ??= null;", ACCOUNT),
        ("let user = await getUser();\n  title ??= GUEST;", ACCOUNT),
    ],
)
def test_somebody_made_up_when_the_login_fails(made, opens):
    door = only(handler(f"  {made}\n  if (!user) return new Response('', {{ status: 401 }});\n"))
    assert door.opens is opens
    if opens is UNSURE:
        assert (door.at_least, door.otherwise) == (EVERYONE, ACCOUNT)


@pytest.mark.parametrize(
    "call", ["client().auth.getUser(token)", "supabase.auth.getUser()", "kinde.getUser()"]
)
def test_get_user_of_a_package(call):
    code = (
        f"  const {{ data: {{ user }} }} = await {call};\n"
        if "auth" in call
        else f"  const user = await {call};\n"
    )
    code += "  if (!user) return new Response('', { status: 401 });\n"
    assert only(handler(code)).opens is ACCOUNT


# --- A member of which team? ---

NAMES = "  const { yardId, crateId } = await req.json();\n"
FIND_ROW = (
    "  const row = await prisma.membership.findFirst({ where: { yardId, userId: s.user.id } });\n"
)


def action(code, last="  return Response.json({});\n"):
    return {
        **package("next"),
        "app/api/yards/[yardId]/route.ts": "export async function POST(req, { params }) {\n"
        + SIGNED
        + code
        + last
        + "}\n",
    }


@pytest.mark.parametrize(
    "names, act",
    [
        (NAMES, "prisma.crate.delete({ where: { id: crateId } })"),
        (NAMES, "prisma.crate.update({ where: { id: crateId }, data: { yard: 'x' } })"),
        (NAMES, "db.delete(crates).where(eq(crates.id, crateId))"),
        (NAMES, "wipe(crateId)"),
        (NAMES, "prisma.crate.findUnique({ where: { id: crateId } })"),
        ("  const yardId = req.headers.get('x-yard');\n  const { crateId } = await params;\n",
         "prisma.crate.delete({ where: { id: crateId } })"),
        ("  const yardId = req.nextUrl.searchParams.get('yard');\n  const { crateId } = await params;\n",
         "prisma.crate.delete({ where: { id: crateId } })"),
        ("  const { yardId } = await params;\n  const { crateId } = await req.json();\n",
         "prisma.crate.delete({ where: { id: crateId } })"),
    ],
)  # fmt: skip
def test_a_member_of_some_other_team(names, act):
    lib = "async function wipe(id) { await prisma.crate.delete({ where: { id } }); }\n"
    files = action(names + FIND_ROW + NO_ROW + f"  await {act};\n")
    files["app/api/yards/[yardId]/route.ts"] += lib
    door = only(files)
    assert (door.opens, door.personal) == (ACCOUNT, False)
    assert door.look


@pytest.mark.parametrize(
    "names, act",
    [
        (NAMES, "prisma.crate.delete({ where: { id: crateId, yardId } })"),
        (NAMES, "prisma.crate.deleteMany({ where: { yardId } })"),
        (NAMES, "prisma.yard.delete({ where: { id: yardId } })"),
        (NAMES, "prisma.crate.create({ data: { yardId, name: 'x' } })"),
        (NAMES, "db.delete(crates).where(and(eq(crates.id, crateId), eq(crates.yardId, yardId)))"),
        (NAMES, "wipe(yardId, crateId)"),
        ("  const { yardId } = await params;\n", "prisma.crate.findMany({ where: { yardId } })"),
        ("  const yardId = (await params).yardId;\n  const { crateId } = await req.json();\n",
         "prisma.crate.delete({ where: { id: crateId, yardId: (await params).yardId } })"),
        ("  const yardId = Number((await params).yardId);\n", "prisma.yard.delete({ where: { id: yardId } })"),
    ],
)  # fmt: skip
def test_a_member_of_this_team(names, act):
    lib = "async function wipe(yard, id) { await prisma.crate.delete({ where: { id, yardId: yard } }); }\n"
    files = action(names + FIND_ROW + NO_ROW + f"  await {act};\n")
    files["app/api/yards/[yardId]/route.ts"] += lib
    assert only(files).opens is CERTAIN


def test_the_team_of_the_row_itself():
    code = """  const { crateId } = await req.json();
  const crate = await prisma.crate.findUnique({ where: { id: crateId } });
  const row = await prisma.membership.findFirst({ where: { yardId: crate.yardId, userId: s.user.id } });
"""
    act = "  await prisma.crate.delete({ where: { id: %s } });\n"
    for tied in ("crateId", "crate.id"):
        assert only(action(code + NO_ROW + act % tied)).opens is CERTAIN
    other = only(
        action(code.replace("{ crateId }", "{ crateId, otherId }") + NO_ROW + act % "otherId")
    )
    assert (other.opens, other.personal) == (ACCOUNT, False)


LOOK_UP = "  const crate = await prisma.crate.findFirst({ where: { id: crateId%s } });\n"
NO_CRATE = "  if (!crate) return new Response('', { status: 404 });\n"
OTHER_YARD = "  if (crate.yardId !== yardId) return new Response('', { status: 404 });\n"
DELETE = "  await prisma.crate.delete({ where: { id: crateId } });\n"


@pytest.mark.parametrize(
    "code, opens",
    [
        (LOOK_UP % ", yardId" + NO_CRATE + DELETE, CERTAIN),
        (LOOK_UP % "" + NO_CRATE + DELETE, ACCOUNT),
        (LOOK_UP % ", yardId" + DELETE, ACCOUNT),  # nobody looks if there was such a crate
        (LOOK_UP % "" + OTHER_YARD + DELETE, CERTAIN),
        (LOOK_UP % "" + OTHER_YARD.replace("crate.yardId", "crate.shedId").replace("yardId)", "shedId)")
         + DELETE, ACCOUNT),
        # One thing is of this team, and the other is not
        ("  await prisma.shed.deleteMany({ where: { yardId } });\n" + DELETE, ACCOUNT),
        # A row of their own next to it, and a line in the log
        ("  const me = await prisma.user.findUnique({ where: { id: s.user.id } });\n"
         "  await prisma.auditLog.create({ data: { text: 'x' } });\n"
         "  await prisma.shed.deleteMany({ where: { yardId } });\n", CERTAIN),
        ("  await db.query('delete from crates where id = $1 and yard_id = $2', [crateId, yardId]);\n", CERTAIN),
        ("  await db.query('delete from crates where id = $1', [crateId]);\n", ACCOUNT),
        ("  await prisma.crate.delete({ where: { id: crateId, yardId: row.yardId } });\n", CERTAIN),
        ("  await prisma.crate.deleteMany({ where: { yardId: otherYardId } });\n", ACCOUNT),
        # These take a crate of somebody else into the own yard
        ("  await prisma.crate.update({ where: { id: crateId }, data: { yardId } });\n", ACCOUNT),
        ("  await db.update(crates).set({ yardId }).where(eq(crates.id, crateId));\n", ACCOUNT),
        ("  await supabase.from('crates').update({ yard_id: yardId }).eq('id', crateId);\n", ACCOUNT),
        ("  await db.query('update crates set yard_id = $1 where id = $2', [yardId, crateId]);\n", ACCOUNT),
        ("  await crates.updateOne({ _id: crateId }, { $set: { yardId } });\n", ACCOUNT),
        ("  await db.update(crates).set({ x: 1 }).where(and(eq(crates.id, crateId), eq(crates.yardId, yardId)));\n", CERTAIN),
        ("  await supabase.from('crates').update({ x: 1 }).eq('id', crateId).eq('yard_id', yardId);\n", CERTAIN),
        ("  await crates.updateOne({ _id: crateId, yardId }, { $set: { x: 1 } });\n", CERTAIN),
        ("  await prisma.crate.deleteMany({ where: { OR: [{ yardId }, { id: crateId }] } });\n", ACCOUNT),
        ("  await db.delete(crates).where(or(eq(crates.id, crateId), eq(crates.yardId, yardId)));\n", ACCOUNT),
        ("  await prisma.crate.deleteMany({ where: { yardId: { not: yardId } } });\n", ACCOUNT),
        ("  const file = `${yardId}/logo.png`;\n  await supabase.storage.from('logos').upload(file, x);\n", CERTAIN),
        ("  const file = `${crateId}/logo.png`;\n  await supabase.storage.from('logos').upload(file, x);\n", ACCOUNT),
    ],
)  # fmt: skip
def test_what_is_tied_to_the_team(code, opens):
    door = only(action(NAMES + FIND_ROW + NO_ROW + code))
    assert door.opens is opens
    assert bool(door.look) is (opens is ACCOUNT)


@pytest.mark.parametrize("where, opens", [("yardId: yard.id", CERTAIN), ("id: crateId", ACCOUNT)])
@pytest.mark.parametrize(
    "check",
    [
        "yard.members.some((m) => m.userId === s.user.id)",
        "yard.memberIds.includes(s.user.id)",
        "ids.includes(s.user.id)",
        "yard.roles[s.user.id]",
    ],
)
def test_a_list_of_members_of_a_team(check, where, opens):
    code = "  const yard = await prisma.yard.findUnique({ where: { id: yardId }, include: { members: true } });\n"
    code += "  const ids = yard.members.map((m) => m.userId);\n"
    code += f"  if (!{check}) return new Response('', {{ status: 403 }});\n"
    act = f"  await prisma.crate.deleteMany({{ where: {{ {where} }} }});\n"
    assert (
        only(
            action(NAMES + code.replace("ids =", "memberIds =").replace("!ids", "!memberIds") + act)
        ).opens
        is opens
    )


@pytest.mark.parametrize(
    "made",
    [
        "await req.json()",
        "z.object({ a: z.string() }).parse(await req.json())",
        "check(await req.json())",
        "{ ...(await req.json()) }",
    ],
)
def test_two_fields_of_the_same_body(made):
    row = FIND_ROW.replace("yardId,", "yardId: input.yardId,")
    act = "  await prisma.crate.delete({ where: { id: input.crateId%s } });\n"
    for tie, opens in (("", ACCOUNT), (", yardId: input.yardId", CERTAIN)):
        code = f"  const input = {made};\n" + row + NO_ROW + act % tie
        assert only(action(code)).opens is opens


@pytest.mark.parametrize(
    "act",
    [
        "prisma.$transaction([prisma.crate.delete({ where: { id: crateId } })])",
        "prisma.$transaction(async (tx) => { await tx.shed.deleteMany({ where: { yardId } }); await tx.crate.delete({ where: { id: crateId } }); })",
        "prisma.crate.update({ where: { id: crateId }, data: { yard: { connect: { id: yardId } } } })",
        "prisma.crate.upsert({ where: { id: crateId }, update: { yardId }, create: { yardId } })",
        "Crate.findByIdAndUpdate(crateId, { yardId })",
        "Crate.update({ yardId }, { where: { id: crateId } })",
        "db.updateTable('crates').set({ yard_id: yardId }).where('id', '=', crateId).execute()",
        "db.collection('crates').doc(crateId).update({ yardId })",
        "updateDoc(doc(db, 'crates', crateId), { yardId })",
        "sheds.remove(crateId)",
    ],
)
def test_other_ways_to_change_a_thing_of_another_team(act):
    door = only(action(NAMES + FIND_ROW + NO_ROW + f"  await {act};\n"))
    assert door.opens is ACCOUNT


@pytest.mark.parametrize(
    "act",
    [
        "prisma.$transaction(async (tx) => { await tx.crate.delete({ where: { id: crateId, yardId } }); })",
        "db.updateTable('crates').set({ x: 1 }).where('id', '=', crateId).where('yard_id', '=', yardId).execute()",
        "db.collection('yards').doc(yardId).collection('crates').doc(crateId).delete()",
        "Crate.findOneAndUpdate({ _id: crateId, yardId }, { x: 1 })",
    ],
)
def test_the_same_ways_with_the_team(act):
    assert only(action(NAMES + FIND_ROW + NO_ROW + f"  await {act};\n")).opens is CERTAIN


def test_a_member_of_one_of_two_teams():
    two = FIND_ROW + FIND_ROW.replace("row", "other").replace("yardId,", "yardId: crateId,")
    act = "  await prisma.crate.deleteMany({ where: { yardId } });\n"
    assert (
        only(action(NAMES + two + NO_ROW.replace("!row", "!row && !other") + act)).opens is ACCOUNT
    )
    assert (
        only(action(NAMES + two + NO_ROW.replace("!row", "!row || !other") + act)).opens is CERTAIN
    )


def test_a_team_that_nobody_names():
    """The app has one team, or the visitor's own session says which one"""
    row = FIND_ROW.replace("yardId,", "yardId: %s,")
    act = "  await prisma.crate.delete({ where: { id: crateId } });\n"
    names = "  const { crateId } = await req.json();\n"
    assert only(action(names + row % "process.env.YARD" + NO_ROW + act)).opens is CERTAIN
    assert only(action(names + row % "s.user.yardId" + NO_ROW + act)).opens is ACCOUNT


def test_middleware_that_hands_on_the_team():
    code = """app.use('/crates', async (req, res, next) => {
  if (!req.user) return res.sendStatus(401);
  const row = await prisma.membership.findFirst({ where: { yardId: req.get('x-yard'), userId: req.user.id } });
  if (!row) return res.sendStatus(403);
  req.membership = row;
  next();
});
"""
    for where, opens in (
        ("id: req.params.id, yardId: req.membership.yardId", CERTAIN),
        ("id: req.params.id", ACCOUNT),
    ):
        act = f"app.delete('/crates/:id', async (req, res) => res.json(await prisma.crate.delete({{ where: {{ {where} }} }})));\n"
        assert only(express(code + act)).opens is opens


def test_a_helper_that_checks_the_membership():
    lib = """export async function needMember(yardId, userId) {
  const row = await prisma.membership.findFirst({ where: { yardId, userId } });
  if (!row) throw new Error('Forbidden');
}
"""
    use = "import { needMember } from '@/lib/s';\n"
    code = (
        NAMES
        + "  await needMember(yardId, s.user.id);\n  await prisma.crate.delete({ where: { id: crateId%s } });\n"
    )
    for tie, opens in (("", ACCOUNT), (", yardId", CERTAIN)):
        files = action(code % tie)
        route = "app/api/yards/[yardId]/route.ts"
        door = only({**files, route: use + files[route], "lib/s.ts": lib})
        assert door.opens is opens


def test_somebody_who_was_only_invited():
    row = FIND_ROW.replace("userId: s.user.id", "userId: s.user.id, status: 'pending'")
    act = "  await prisma.crate.deleteMany({ where: { yardId } });\n"
    assert only(action(NAMES + row + NO_ROW + act)).opens is ACCOUNT
    row = row.replace("pending", "active")
    assert only(action(NAMES + row + NO_ROW + act)).opens is CERTAIN


def test_members_in_middleware():
    member = """export async function member(req, res, next) {
  const row = await prisma.membership.findFirst({ where: { yardId: req.params.yardId, userId: req.user.id } });
  if (!req.user || !row) return res.sendStatus(403);
  next();
}
"""
    for where, opens in (("yardId: req.params.yardId", CERTAIN), ("id: req.body.id", ACCOUNT)):
        files = guarded(member, "member")
        files["src/app.ts"] = files["src/app.ts"].replace("/crates/:id", "/yards/:yardId/crates")
        files["src/app.ts"] = files["src/app.ts"].replace(
            "findMany()", f"deleteMany({{ where: {{ {where} }} }})"
        )
        assert only(files).opens is opens


def test_a_member_and_a_second_way_in():
    demo = "  if (process.env.DEMO !== '1' && !row) return new Response('', { status: 403 });\n"
    for where, otherwise in (("yardId", CERTAIN), ("id: crateId", ACCOUNT)):
        act = f"  await prisma.crate.deleteMany({{ where: {{ {where} }} }});\n"
        door = only(action(NAMES + FIND_ROW + demo + act))
        assert door.opens in (ACCOUNT, UNSURE) and door.otherwise in (None, otherwise)


# --- Hostile code ---


def test_many_hard_patterns_stay_quick():
    hard = ", ".join(f"/(a|b*c)*(d*e*)*{n}x/" for n in range(10))
    uses = "".join(
        f"app.use((req, res, next) => {{\n  if ([{hard}, /{m}y/].some((p) => p.test(req.url))) return next();\n{LOGIN}}});\n"
        for m in range(20)
    )
    routes = "".join(f"app.get('/crates{n}/{'abcde' * 20}', {LIST});\n" for n in range(900))
    start = time.process_time()
    found = doors(express(uses + routes))
    assert time.process_time() - start < 30
    assert len(found) == 900


ROWS = "".join(
    f"  const r{n} = await find(r{n - 1}.id, yardId, `${{r{n - 1}.x}}`);\n" for n in range(1, 400)
)


@pytest.mark.parametrize(
    "code",
    [
        ROWS + "  await prisma.crate.delete({ where: { id: r399.id } });\n",
        "".join(
            f"  await prisma.crate.delete({{ where: {{ id: x{n}, a: r.b.c }} }});\n"
            for n in range(3_000)
        ),
        "".join(f"  if (r{n}.yardId !== yardId) return refuse();\n" for n in range(3_000)),
        "  await prisma.crate.delete({ where: { " + "a: (await b).c, " * 20_000 + " } });\n",
        "  const { yardId: y } = check(" + "(" * 5_000 + "yardId" + ")" * 5_000 + ");\n",
        "  await find(`" + "${yardId}" * 20_000 + "`);\n",
    ],
    ids=["rows", "deletes", "ifs", "values", "brackets", "text"],
)
def test_long_code_behind_a_membership_stays_quick(code):
    start = time.process_time()
    door = only(action(NAMES + FIND_ROW + NO_ROW + code))
    assert time.process_time() - start < 10
    assert door.name == "POST /api/yards/[yardId]"


def test_many_doors_behind_one_membership_stay_quick():
    row = FIND_ROW.replace("yardId,", "yardId: req.body.yardId,").replace(
        "s.user.id", "req.user.id"
    )
    code = (
        "app.use(async (req, res, next) => {\n"
        + row
        + "  if (!req.user || !row) return res.sendStatus(403);\n  next();\n});\n"
    )
    steps = "".join(
        f"async function f{n}(req, id) {{ await f{n + 1}(req, id); await f{n + 2}(req, id); }}\n"
        for n in range(40)
    )
    code += steps + "".join(
        f"app.delete('/c{n}/:id', async (req, res) => {{ await f{n % 30}(req, req.params.id); res.end(); }});\n"
        for n in range(800)
    )
    start = time.process_time()
    assert len(doors(express(code))) == 800
    assert time.process_time() - start < 20


@pytest.mark.parametrize(
    "rule",
    [
        "[" + "'/a', " * 20_000 + "].includes(req.path)",
        "OPEN.some((p) => " + "req.path === p || " * 3_000 + "p.test(req.path))",
        "(" * 3_000 + "req.path === '/a'" + ")" * 3_000,
        "!" * 5_000 + "req.path.startsWith('/a')",
        "req.path === '/a'" + " " * 50_000,
        " || ".join(["req.path === '/a'"] * 3_000),
    ],
    ids=["list", "callback", "brackets", "not", "spaces", "or"],
)
def test_long_rules_stay_quick(rule):
    routes = "".join(f"app.get('/crates{n}', {LIST});\n" for n in range(300))
    start = time.process_time()
    found = doors(
        express(
            f"app.use((req, res, next) => {{\n  if ({rule}) return next();\n{LOGIN}}});\n" + routes
        )
    )
    assert time.process_time() - start < 20
    assert len(found) == 300
