"""The doors of JavaScript apps: who gets through, and what is behind them."""

import time
from pathlib import Path
from textwrap import indent

import pytest
from cases import load_cases

from breaksec.doors import Does, Opens, javascript
from breaksec.models import Repo

E, A, C, U = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE
BLIND = Path(__file__).parents[1] / "breaker"
NEXT = {"package.json": '{"dependencies": {"next": "16.0.0"}}'}


def doors(files):
    return {d.name: d for d in javascript.check(Repo(Path(), files))}


def handler(body, **more):
    """One Next.js route with this code."""
    body = indent(body, "  ")
    files = {**NEXT, "app/api/boats/route.ts": f"export async function POST(req) {{\n{body}\n}}\n"}
    return doors({**files, **more})["POST /api/boats"]


SAVE = "await prisma.boat.update({ where: { id }, data: { price } });"
LOGIN = "const session = await auth();\nif (!session) return new Response('', { status: 401 });\n"


@pytest.mark.parametrize(
    "check, opens",
    [
        ("", E),
        (LOGIN, A),
        ("const { userId } = await auth();\nif (!userId) redirect('/login');", A),
        (LOGIN + "if (session.user.role !== 'vet') return new Response('', { status: 403 });", C),
        (LOGIN + "if (!['vet', 'boss'].includes(session.user.role)) throw new Error('no');", C),
        ("if (req.headers.get('x-key') !== process.env.CRON_SECRET) return new Response('', { status: 401 });", C),  # noqa: E501
        # A check that lets the wrong people through, or nobody out
        ("const session = await auth();\nif (session) return redirect('/home');", E),
        ("const session = await auth();\nconsole.log(session.user.role === 'admin');", E),
        ("const session = await auth();\nif (!session) console.log('nobody');", E),
        ("const session = await auth();\nif (session.user.role === 'admin') return listAll();", E),
        ("const session = await auth();\nif (!session && price > 5) return redirect('/login');", U),
        (LOGIN + "if (session.user.role === 'banned') return new Response('', { status: 403 });", U),  # noqa: E501
        (LOGIN + "if (session.user.role !== 'member') return new Response('', { status: 403 });", A),  # noqa: E501
        # It only holds for some requests
        (LOGIN + "if (price > 5) { if (session.user.role !== 'admin') return redirect('/'); }", A),
        ("const boats = await getBoats(req.user?.id);\nif (!boats) return new Response('', { status: 404 });", E),  # noqa: E501
        ("const me = await prisma.member.findUnique({ where: { id: req.user.id } });\n"
         "if (!me.isKeeper) return new Response('', { status: 403 });", C),
        ("[1].map((x) => { if (!session) throw new Error('Unauthorized'); });", E),
        # Anyone can claim this
        ("const { role } = await req.json();\nif (role !== 'admin') return new Response('', { status: 403 });", U),  # noqa: E501
        ("const role = req.headers.get('x-role');\nif (role !== 'admin') return redirect('/');", U),
        # A switch of the server is no secret
        ("if (process.env.SHOP_OPEN !== '1') return new Response('', { status: 404 });", E),
        ("if (!valid(price)) return new Response('', { status: 400 });", E),
    ],
)  # fmt: skip
def test_who_can_open_it(check, opens):
    found = handler(f"{check}\n{SAVE}")
    assert (found.opens, found.does) == (opens, Does.CHANGES)


@pytest.mark.parametrize(
    "helper, use, opens",
    [
        ("const user = await currentUser(); if (!user) redirect('/login'); return user;", "await guard();", A),  # noqa: E501
        ("const user = await currentUser(); if (user?.role !== 'vet') notFound();", "await guard();", C),  # noqa: E501
        # It only answers, and nobody listens
        ("const user = await currentUser(); if (!user) return null; return user;", "await guard();", E),  # noqa: E501
        ("const user = await currentUser(); if (!user) return null; return user;",
         "if (!(await guard())) return redirect('/login');", A),
        ("const user = await currentUser(); return user?.role === 'vet';",
         "if (!(await guard())) return new Response('', { status: 403 });", C),
        ("const user = await currentUser(); return user?.role === 'vet';", "const ok = await guard();", E),  # noqa: E501
        ("const user = await currentUser(); if (!user) return Response.json({}, { status: 401 }); return null;",  # noqa: E501
         "const refused = await guard();\nif (refused) return refused;", A),
        # Not every visitor comes to the check
        ("if (!cookies().get('sid')) return null; const user = await currentUser(); if (!user) throw new Error();",  # noqa: E501
         "await guard();", E),
    ],
)  # fmt: skip
def test_checks_in_a_helper(helper, use, opens):
    files = {"lib/guard.ts": f"export async function guard() {{\n  {helper}\n}}\n"}
    use = indent(f"{use}\n{SAVE}", "  ")
    text = (
        f"import {{ guard }} from '@/lib/guard';\nexport async function POST(req) {{\n{use}\n}}\n"
    )
    files["app/api/boats/route.ts"] = text
    assert doors({**NEXT, **files})["POST /api/boats"].opens is opens


@pytest.mark.parametrize(
    "code, personal",
    [
        ("await prisma.boat.update({ where: { id, ownerId: session.user.id }, data });", True),
        ("await prisma.booking.create({ data: { boatId, userId: session.user.id } });", True),
        ("const userId = session.user.id;\nawait db.insert(bookings).values({ boatId, userId });", True),  # noqa: E501
        ("await sql`update boats set name = ${name} where owner_id = ${session.user.id}`;", True),
        ("const boat = await prisma.boat.findUnique({ where: { id } });\n"
         "if (boat.ownerId !== session.user.id) return new Response('', { status: 403 });\n" + SAVE, True),  # noqa: E501
        (SAVE, False),
        # Who did it is not whose it is
        ("await prisma.boat.update({ where: { id }, data: { closedBy: session.user.id } });", False),  # noqa: E501
        ("await prisma.auditLog.create({ data: { userId: session.user.id } });\n" + SAVE, False),
        # Their own account, and then a boat of anybody
        ("const me = await prisma.user.findUnique({ where: { id: session.user.id } });\n" + SAVE, False),  # noqa: E501
        ("await prisma.user.update({ where: { id: session.user.id }, data: { name } });", True),
        ("console.log(session.user.name);\n" + SAVE, False),
    ],
)  # fmt: skip
def test_does_it_use_who_is_asking(code, personal):
    found = handler(f"{LOGIN}{code}")
    assert (found.opens, found.personal, bool(found.look)) == (A, personal, not personal)


def test_middleware_and_layouts():
    page = "export default async function Page() {\n  await prisma.boat.findMany();\n}\n"
    middleware = """
const open = ["/", "/login"];
export async function middleware(request) {
  const { pathname } = request.nextUrl;
  if (open.includes(pathname)) return NextResponse.next();
  const user = await getUser();
  if (!user) return NextResponse.redirect(new URL("/login", request.url));
  if (pathname.startsWith("/office") && user.role !== "boss") return NextResponse.redirect("/");
  return NextResponse.next();
}
export const config = { matcher: ["/((?!api|_next).*)"] };
"""
    layout = "export default async function L() {\n  await requireRole('vet');\n  return null;\n}\n"
    files = {**NEXT, "middleware.ts": middleware, "app/(shop)/vets/layout.tsx": layout}
    for place in ("", "login/", "boats/", "office/", "(shop)/vets/"):
        files[f"app/{place}page.tsx"] = page
    files["app/api/boats/route.ts"] = "export const GET = () => prisma.boat.findMany();\n"
    found = {name: door.opens for name, door in doors(files).items()}
    assert found == {
        "/": E, "/login": E, "/boats": A, "/office": C, "/vets": C, "GET /api/boats": E,
    }  # fmt: skip


def test_next_actions_and_old_pages():
    files = {
        **NEXT,
        "app/actions.ts": "'use server';\nexport async function a(id) {\n"
        "  await prisma.boat.delete({ where: { id } });\n}\nexport type B = string;\n",
        "app/page.tsx": "export default async function P() {\n  const user = await requireUser();\n"
        "  async function save(form) {\n    'use server';\n    await prisma.boat.create({ data });\n"  # noqa: E501
        "  }\n  return <form action={save} />;\n}\n",
        "app/shop/page.tsx": "'use client';\nexport default function P() {\n  useUser();\n}\n",
        "pages/api/boats.ts": "export default async function h(req, res) {\n"
        "  if (req.method === 'DELETE') {\n    const s = await getSession(req);\n"
        "    if (!s) return res.status(401).end();\n    await prisma.boat.delete({ where });\n  }\n"
        "  if (req.method === 'GET') {\n    res.json(await prisma.boat.findMany());\n  }\n}\n",
        "pages/_app.tsx": "export default function App() {}\n",
    }
    found = {name: (d.kind, d.opens, d.does) for name, d in doors(files).items()}
    assert found == {
        "a": ("action", E, Does.DELETES),
        "/": ("page", A, Does.SHOWS),  # the form is a door of its own...
        "save": ("action", E, Does.CHANGES),  # ...and the check of the page doesn't help it
        "/shop": ("page", U, Does.SHOWS),
        "DELETE /api/boats": ("address", A, Does.DELETES),
        "GET /api/boats": ("address", E, Does.READS),
    }


def test_servers():
    files = {
        "package.json": '{"dependencies": {"express": "5.0.0"}}',
        "auth.js": "exports.login = (req, res, next) => {\n  if (!req.session.sailorId) return "
        "res.status(401).end();\n  next();\n};\nexports.boss = (req, res, next) =>\n"
        "  req.user?.isBoss ? next() : res.sendStatus(403);\n"
        "exports.load = (req, res, next) => {\n  if (!req.session.sailorId) return next();\n"
        "  if (!req.user) return res.status(401).end();\n  next();\n};\n",
        "app.js": "const express = require('express');\nconst { login, boss, load } = require('./auth');\n"  # noqa: E501
        "const app = express();\napp.use(load);\n"
        "app.get('/boats', (req, res) => res.json(db.query('select * from boats')));\n"
        "app.post('/boats', login, (req, res) => db.query('insert into boats (name) values ($1)', [n]));\n"  # noqa: E501
        "app.delete('/boats/:id', login, boss, (req, res) => db.query('delete from boats'));\n",
    }  # fmt: skip
    found = {name: (d.opens, d.does) for name, d in doors(files).items()}
    assert found == {
        "GET /boats": (U, Does.READS),  # load() lets guests in, and nobody knows whom else
        "POST /boats": (A, Does.CHANGES),
        "DELETE /boats/:id": (C, Does.DELETES),
    }


LOGIN_OR_THROW = "const user = await currentUser();\n  if (!user) throw unauthorized();\n"
SHAPES = {
    "a function that returns middleware": (
        "export const need = (role) => async (req, res, next) => {\n"
        "  if (req.user.role !== role) return res.status(403).end();\n  next();\n};\n",
        "need('supervisor')", C),
    "the same with a name inside": (
        "export function need(role) {\n  const check = async (req, res, next) => {\n"
        "    if (req.user.role !== role) return res.status(403).end();\n    next();\n  };\n"
        "  return check;\n}\n",
        "need('supervisor')", C),
    "everyone has this role": (
        "export const need = (role) => (req, res, next) => {\n"
        "  if (req.user.role !== role) return res.status(403).end();\n  next();\n};\n",
        "need('customer')", A),
    "a helper refuses": (
        "const stop = () => { throw new HttpError(401); };\nexport const need = (req, res, next) => {\n"  # noqa: E501
        "  if (!req.user) stop();\n  next();\n};\n", "need", A),
    "open during development": (
        "export const need = (req, res, next) => {\n"
        "  if (process.env.NODE_ENV === 'development') return next();\n"
        "  if (!req.user) return res.status(401).end();\n  next();\n};\n", "need", U),
    "guests may pass": (
        "export const need = (req, res, next) => {\n  if (req.query.guest) return next();\n"
        "  if (!req.user) return res.status(401).end();\n  next();\n};\n", "need", U),
    "only the name says it": (
        "export const requireUser = (req, res, next) => magic(req, res, next);\n"
        "export { requireUser as need };\n", "requireUser", U),
}  # fmt: skip


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize(
    "index", ["export * from './guard';\n", "import { NAME } from './guard';\nexport { NAME };\n"]
)  # noqa: E501
def test_shapes_of_guards(shape, index):
    code, use, opens = SHAPES[shape]
    name = use.partition("(")[0]
    files = {
        "package.json": '{"dependencies": {"express": "5.0.0"}}',
        "src/auth/guard.ts": code,
        "src/auth/index.ts": index.replace("NAME", name),
        "src/app.ts": f"import express from 'express';\nimport {{ {name} }} from './auth';\n"
        f"const app = express();\napp.post('/boats', {use}, (req, res) => prisma.boat.create({{ data }}));\n",  # noqa: E501
    }
    assert doors(files)["POST /boats"].opens is opens


@pytest.mark.parametrize(
    "wrap, opens", [("withRole('vet', save)", C), ("withRole('user', save)", A)]
)
def test_wrappers_from_an_index(wrap, opens):
    files = {
        **NEXT,
        "lib/auth/index.ts": "export * from './wrap';\n",
        "lib/auth/wrap.ts": "export function withRole(role, handler) {\n  return async (req) => {\n"
        f"  {LOGIN_OR_THROW}    if (user.role !== role) return new Response('', {{ status: 403 }});\n"  # noqa: E501
        "    return handler(req, user);\n  };\n}\n",
        "app/api/boats/route.ts": "import { withRole } from '@/lib/auth';\n"
        f"async function save(req, user) {{\n  {SAVE}\n}}\nexport const POST = {wrap};\n",
    }
    found = doors(files)["POST /api/boats"]
    assert (found.opens, found.does) == (opens, Does.CHANGES)


def test_functions_in_the_cloud():
    edge = "Deno.serve(async (req) => {\n  await db.from('boats').delete().eq('id', id);\n});\n"
    files = {
        "supabase/functions/sink-boat/index.ts": edge,
        "supabase/functions/_shared/x.ts": edge,
        "functions/index.js": "const { onCall, HttpsError } = require('firebase-functions/v2/https');\n"  # noqa: E501
        "exports.rename = onCall(async ({ auth, data }) => {\n"
        "  if (!auth) throw new HttpsError('unauthenticated', 'x');\n"
        "  await db.collection('boats').doc(data.id).update({ name });\n});\n"
        "exports.nightly = onSchedule('every day', async () => {});\n",
    }  # fmt: skip
    found = {name: (d.opens, d.does) for name, d in doors(files).items()}
    assert found == {
        "/functions/v1/sink-boat": (E, Does.DELETES),
        "rename": (A, Does.CHANGES),
    }


def test_pages_in_the_browser():
    files = {
        "package.json": '{"dependencies": {"vite": "7.0.0"}}',
        "src/App.tsx": """
import Boats from "./Boats";
import Office from "./Office";
export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Boats />} />
      <Route path="/office" element={<RequireAuth />}>
        <Route path="crew" element={<Office />} />
      </Route>
      <Route path="/me" element={<Me />} />
    </Routes>
  );
}
function Me() {
  const { user } = useAuth();
}
""",
        "src/Boats.tsx": "export default function Boats() {}\n",
        "src/Office.tsx": "\nexport default function Office() {}\n",
    }
    found = doors(files)
    assert {n: d.opens for n, d in found.items() if n != "/office"} == {
        "/": E, "/office/crew": U, "/me": U,
    }  # fmt: skip
    assert (found["/office/crew"].path, found["/office/crew"].line) == ("src/Office.tsx", 2)
    assert all(d.does is Does.SHOWS for d in found.values())


def test_tests_are_no_doors():
    files = {**NEXT, "app/api/boats/route.test.ts": "export function GET() {}\n"}
    assert not doors(files)


def test_hidden_test_apps():
    """Every missing check for staff in these apps must be a door that is open too wide."""
    cases = [case for name in ("blind7", "blind8") for case in load_cases(BLIND / name)]
    cases = [case for case in cases if "python" not in case.folder.parts]
    missed, looks, alarms = [], 0, 0
    for case in cases:
        found = javascript.check(case.repos["vulnerable"])
        for line in case.expected:
            place, threat = line.split()
            if threat != "t01":
                continue
            path, _, number = place.rpartition(":")
            near = [d for d in found if d.path == path]
            near = min(near, key=lambda d: abs(d.line - int(number)), default=None)
            if near is None or near.opens not in (E, A):
                missed.append(place)
            looks += bool(near and near.look)
        alarms += sum(bool(d.look) for d in javascript.check(case.repos["safe"]))
    assert not missed
    assert looks >= 20
    assert alarms <= 22


@pytest.mark.parametrize(
    "text",
    [
        "export async function GET() {" + "if (a) {" * 20_000,
        "export async function GET() {" + "if (!user) return x;\n" * 20_000 + "}",
        "export async function GET() {" + "await prisma.boat.findMany({ where: { a: user.id } });\n" * 5_000 + "}",  # noqa: E501
        "export const GET = " + "(" * 50_000,
        "export async function GET() { if (" + "a && " * 50_000 + "b) return x; }",
        "export async function GET() { if (" + "!(" * 20_000 + "b" + ")" * 20_000 + ") return x; }",
        "".join(f"export function f{i}() {{ f{i + 1}(); f{i + 2}(); }}\n" for i in range(5_000))
        + "export function GET() { f1(); }",
        "export function GET() {\n" + "".join(f"const a{i} = f(a{i + 1}, a{i + 2});\n" for i in range(5_000)) + "}",  # noqa: E501
        "<Route path='/x' element={<A " * 20_000,
        "{ path: '/a', children: [" * 20_000,
        "'use server';\n" + "(a) => { 'use server';" * 20_000,
        "export function GET() { `" + "${a}" * 50_000 + "` }",
    ],
)  # fmt: skip
def test_hostile_files_are_quick(text):
    files = {**NEXT, "app/a/route.ts": text, "vite/src/App.tsx": text}
    files["vite/package.json"] = '{"dependencies": {"vite": "7.0.0"}}'
    files["s/package.json"] = '{"dependencies": {"express": "5.0.0"}}'
    files["s/a.js"] = "const app = express();\napp.get('/a', " + text + ");"
    start = time.process_time()
    javascript.check(Repo(Path(), files))
    assert time.process_time() - start < 10


VITE = {"package.json": '{"dependencies": {"vite": "7.0.0"}}'}
SEND = "export default async function handler(req, res) {\n  res.send('ok');\n}\n"
EXPRESS = "import express from 'express';\nconst app = express();\n"
ROUTED = EXPRESS + "app.get('/api/boats', (req, res) => res.json([]));\nexport default app;\n"


def vercel_notes(files):
    notes = javascript.not_checked(Repo(Path(), {**VITE, **files}))
    return [note for note in notes if "Vercel" in note]


@pytest.mark.parametrize(
    "path, code",
    [
        ("api/send.ts", SEND),
        ("api/mail/send.js", "module.exports = async (req, res) => res.end();\n"),
        ("api/send.js", "module.exports = handler;\n"),
        ("api/send.mjs", "export default { fetch: () => new Response('ok') };\n"),
        ("api/send.ts", "export async function POST(request: Request) {}\n"),
        ("api/send.ts", "export const GET = () => new Response('ok');\n"),
        ("api/send.ts", "const handler = () => {};\nexport { handler as POST };\n"),
        ("api/send.ts", "export { default } from '../lib/send';\n"),
        ("api/tests/send.ts", SEND),
    ],
)  # fmt: skip
def test_vercel_functions_are_reported(path, code):
    (note,) = vercel_notes({path: code})
    assert note.startswith("NOT CHECKED: 1 file(s) in api/")


def test_vercel_functions_of_an_app_in_a_monorepo_are_counted():
    files = {"apps/web/package.json": VITE["package.json"]}
    files |= {"apps/web/api/a.ts": SEND, "apps/web/api/b.ts": SEND}
    (note,) = vercel_notes(files)
    assert " 2 file(s) " in note and "apps/web" not in note


def test_vercel_function_next_to_a_listed_server():
    (note,) = vercel_notes({"api/index.ts": ROUTED, "api/send.ts": SEND})
    assert " 1 file(s) " in note


@pytest.mark.parametrize(
    "files",
    [
        {"app/api/send/route.ts": "export async function POST() {}\n", **NEXT},
        {"pages/api/send.ts": SEND, **NEXT},
        {"src/api/client.ts": "export default axios.create();\n"},
        {"api/send.test.ts": SEND},
        {"api/types.d.ts": "export default function handler(): void;\n"},
        {"api/_auth.ts": SEND},
        {"api/_lib/auth.ts": SEND},
        {"api/.old/send.ts": SEND},
        {"api/db.ts": "export const db = connect();\nexport function getBoats() {}\n"},
        {"api/db.js": "module.exports = { getBoats };\n"},
        {"api/types.ts": "export default interface Boat {}\n"},
        {"api/send.ts": "// export default handler\nconst text = 'module.exports = x';\n"},
        # A server in api/ whose routes are listed
        {"api/index.ts": ROUTED},
        {"api/index.ts": "import app from '../server/app';\nexport default app;\n",
         "server/app.ts": ROUTED},
        {"api/index.js": "module.exports = require('../server');\n",
         "server/index.js": "const app = require('./app');\nmodule.exports = app;\n",
         "server/app.js": ROUTED},
        # A separate server with its own package.json
        {"api/package.json": '{"dependencies": {"express": "5.0.0"}}',
         "api/controllers/boats.js": "module.exports = listBoats;\n"},
    ],
)  # fmt: skip
def test_no_vercel_warning(files):
    assert vercel_notes(files) == []


@pytest.mark.parametrize(
    "text",
    ["export {" * 50_000, "export {" + " GET" * 100_000, " " * 200_000, "export " * 50_000],
)
def test_hostile_api_files_are_quick(text):
    start = time.process_time()
    vercel_notes({f"api/f{n}.ts": text for n in range(3)})
    assert time.process_time() - start < 10


def notes(files):
    return javascript.not_checked(Repo(Path(), files))


EXPRESS_APP = '{"dependencies": {"express": "5.0.0"}}'
VITE_SERVER = '{"dependencies": {"express": "5.0.0", "vite": "7.0.0"}}'
PAGE = "export default function P() {}\n"
DELETE = "await prisma.boat.delete({ where: { id } });"
ROUTE = f"export async function DELETE(req) {{\n  {DELETE}\n}}\n"


def deleter(name):
    return f"export async function {name}(id) {{\n  {DELETE}\n}}\n"


@pytest.mark.parametrize("path", ["server.js", "app.ts", "routes/boats.js"])
def test_the_server_of_a_vite_app(path):
    code = EXPRESS + f"app.delete('/api/boats/:id', async (req, res) => {{ {DELETE} }});\n"
    found = doors({"package.json": VITE_SERVER, path: code, "src/App.tsx": PAGE})
    assert found["DELETE /api/boats/:id"].opens is E


def test_next_app_with_a_package_json_inside():
    for text in ('{"type": "module"}', "{}", '{"dependencies": {"zod": "4.0.0"}}'):
        files = {**NEXT, "app/api/package.json": text, "app/api/boats/route.ts": ROUTE}
        assert doors(files)["DELETE /api/boats"].opens is E
        files = {"web/package.json": NEXT["package.json"]} | {
            f"web/{path}": code for path, code in files.items() if path != "package.json"
        }
        assert doors(files)["DELETE /api/boats"].opens is E


def test_react_router_below_a_package_json_without_packages():
    files = {
        **VITE,
        "src/package.json": '{"type": "module"}',
        "src/App.tsx": '<Route path="/office" element={<Office />} />',
    }
    assert "/office" in doors(files)


def test_server_actions_of_another_package():
    files = {
        "web/package.json": NEXT["package.json"],
        "db/package.json": '{"dependencies": {"zod": "4.0.0"}}',
        "db/actions.ts": "'use server';\n" + deleter("sink"),
    }
    assert doors(files)["sink"].opens is E


def test_a_long_export_list():
    names = [f"publicActionNumber{n}" for n in range(60)]
    body = "".join(f"async function {n}(id) {{\n  {DELETE}\n}}\n" for n in names)
    files = {**NEXT, "app/actions.ts": f"'use server';\n{body}export {{ {', '.join(names)} }};\n"}
    assert set(names) <= set(doors(files))
    assert notes(files) == []


@pytest.mark.parametrize(
    "code, name",
    [
        ("export { sink, raise } from '../lib/db';\n", "sink"),
        ("export { sink as drown } from '../lib/db';\n", "drown"),
        ("import { sink } from '../lib/db';\nexport { sink };\n", "sink"),
        ("import { sink } from '../lib/db';\nexport default sink;\n", "default"),
        (f"async function save(id) {{\n  {DELETE}\n}}\nexport default save;\n", "save"),
    ],
)
def test_other_ways_to_export_an_action(code, name):
    files = {**NEXT, "app/actions.ts": "'use server';\n" + code}
    files["lib/db.ts"] = deleter("sink") + deleter("raise")
    assert doors(files)[name].does is Does.DELETES
    assert notes(files) == []


@pytest.mark.parametrize(
    "text",
    [
        "'use server';\nexport * from '../lib/db';\n",
        "'use server';\nexport { sink } from 'some-package';\n",
        "export default function P() {\n  async function sink({ a } = f(1)) {\n"
        "    'use server';\n  }\n}\n",
    ],
)
def test_server_actions_that_cannot_be_read(text):
    (note,) = notes({**NEXT, "app/actions.ts": text})
    assert note.startswith("ONLY PARTLY CHECKED: BREAK could not read every page")


@pytest.mark.parametrize(
    "text",
    [
        "'use server';\n" + deleter("sink") + "export type Boat = string;\n",
        "export default function P() {\n  async function sink(form: FormData) {\n"
        "    'use server';\n  }\n  const sunk = async () => { 'use server'; };\n}\n",
        'export default function P() {\n  return <pre>{`\n"use server";\n`}</pre>;\n}\n',
    ],
)
def test_server_actions_that_can_be_read(text):
    assert notes({**NEXT, "app/actions.tsx": text}) == []


def inline_actions(count):
    actions = "".join(
        f"  async function a{n}(id) {{\n    'use server';\n  }}\n" for n in range(count)
    )
    return {**NEXT, "app/page.tsx": f"export default function P() {{\n{actions}}}\n"}


def test_actions_inside_each_other_do_not_take_for_ever():
    text = "(a) => { 'use server';" * 1_000 + "}" * 1_000
    files = {**NEXT, "app/actions.ts": text + " " * 100_000}
    (note,) = notes(files)
    assert "1 file(s)" in note


def test_one_action_under_many_names_is_not_read_for_ever():
    names = ", ".join(f"sink as s{n}" for n in range(200))
    body = f"  {DELETE}\n{'  log();' * 2_000}"
    files = {**NEXT, "app/actions.ts": f"'use server';\nexport {{ {names} }} from '../lib/db';\n"}
    files["lib/db.ts"] = f"export async function sink(id) {{\n{body}\n}}\n"
    assert 0 < len(doors(files)) < 200
    assert len(notes(files)) == 1


def test_many_inline_actions(monkeypatch):
    assert "a119" in doors(inline_actions(120))
    assert notes(inline_actions(120)) == []
    monkeypatch.setattr(javascript, "_MAX_ACTIONS", 100)
    assert len(notes(inline_actions(100))) == 0
    (note,) = notes(inline_actions(101))
    assert "1 file(s)" in note


def test_too_many_pages_in_the_browser(monkeypatch):
    tags = "".join(f'<Route path="/p{n}" element={{<A />}} />\n' for n in range(4))
    files = {**VITE, "src/App.tsx": tags}
    assert notes(files) == []
    monkeypatch.setattr(javascript, "_MAX_PAGES", 3)
    (note,) = notes(files)
    assert "1 file(s)" in note


def test_a_route_tag_too_long_to_read():
    files = {**VITE, "src/App.tsx": f'<Route title="{"x" * 6_000}" path="/office" />'}
    (note,) = notes(files)
    assert "1 file(s)" in note


def test_a_staff_route_without_an_address_is_mentioned():
    code = (
        "const requireAdmin = (req, res, next) => {\n"
        "  if (req.user.role !== 'admin') return res.sendStatus(403);\n  next();\n};\n"
        "app.delete(process.env.PATH_OF_IT, requireAdmin, (req, res) => res.end());\n"
    )
    (note,) = notes({"package.json": EXPRESS_APP, "index.js": EXPRESS + code})
    assert note.startswith("ONLY PARTLY CHECKED: 1 route(s)")


def test_default_export_after_another_export_list():
    """The page is the one that is exported as default, not the first list with `from`."""
    files = {
        **NEXT,
        "app/page.tsx": "export { helper } from './helper';\nexport { default } from './open';\n",
        "app/helper.ts": "export default async function h() {\n  await requireRole('vet');\n}\n",
        "app/open.tsx": PAGE,
    }
    assert doors(files)["/"].opens is E


@pytest.mark.parametrize(
    "code",
    [
        "export { Office as default } from '../../lib/ui';\n",
        "function Office() {}\nexport { Office as default };\n",
        "'use client';\nexport { Office as default } from '../../lib/ui';\n",
    ],
)
def test_pages_passed_on(code):
    files = {**NEXT, "app/office/page.tsx": code, "lib/ui.tsx": "export function Office() {}\n"}
    assert "/office" in doors(files)
    assert notes(files) == []


@pytest.mark.parametrize(
    "files",
    [
        {"app/page.tsx": "export { default } from '@acme/ui';\n"},
        {"app/page.tsx": "export * from '../lib/ui';\n"},
        {"pages/office.tsx": "export { default } from '@acme/ui';\n"},
        {"app/a/route.ts": "export * from 'some-package';\n"},
    ],
)
def test_next_files_that_cannot_be_read(files):
    (note,) = notes({**NEXT, **files})
    assert "1 file(s)" in note


@pytest.mark.parametrize(
    "files",
    [
        {"pages/parts/button.ts": "export const size = 3;\n"},
        {"app/a/route.ts": ""},
        {"app/a/route.ts": "export const dynamic = 'force-dynamic';\n"},
        {"app/a/route.ts": "'use server';\nexport async function buy() {}\n"},
        {"app/a/route.ts": "export const { GET, POST } = handlers;\n"},
        {"app/a/route.ts": "export { handler as GET, handler as POST };\n"},
    ],
)
def test_next_files_that_need_no_note(files):
    assert notes({**NEXT, **files}) == []


def test_export_all_in_a_route():
    files = {**NEXT, "app/a/route.ts": "export * from '../../lib/wipe';\n", "lib/wipe.ts": ROUTE}
    assert doors(files)["DELETE /a"].opens is E
    assert notes(files) == []


RAW = "import http from 'node:http';\nhttp.createServer(async (req, res) => res.end()).listen(3);\n"
WORKER = (
    "export default {\n  async fetch(request, env) {\n    return new Response('ok');\n  },\n};\n"  # noqa: E501
)


def server_notes(files):
    return [note for note in notes({**NEXT, **files}) if "without a framework" in note]


@pytest.mark.parametrize(
    "path, code",
    [
        ("netlify/functions/wipe.ts", "export default async () => new Response('ok');\n"),
        ("netlify/functions/wipe.js", "exports.handler = async () => ({});\n"),
        ("web/netlify/functions/wipe.mjs", "export const handler = async () => ({});\n"),
        ("netlify/edge-functions/wipe.ts", "export default () => new Response('ok');\n"),
        ("worker/index.ts", WORKER),
        ("src/index.ts", "export default {\n  fetch: async (req: Request, env: Env) => ok(),\n};\n"),  # noqa: E501
        ("functions/api/wipe.ts", "export async function onRequestPost(context) {}\n"),
        ("server.ts", RAW),
        ("server.js", "const { createServer } = require('https');\ncreateServer(handle);\n"),
        ("main.ts", "Deno.serve(async () => new Response('ok'));\n"),
        ("main.ts", "Bun.serve({ fetch: () => new Response('ok') });\n"),
    ],
)  # fmt: skip
def test_servers_without_a_framework_are_reported(path, code):
    (note,) = server_notes({path: code})
    assert note.startswith("NOT CHECKED: 1 file(s) answer requests")


def test_a_worker_of_wrangler_with_one_argument():
    files = {
        "package.json": '{"devDependencies": {"wrangler": "4.0.0"}}',
        "src/index.ts": "export default {\n  fetch(request) {},\n};\n",
    }
    (note,) = [n for n in notes(files) if "without a framework" in n]


HONO = "import { Hono } from 'hono';\nconst app = new Hono();\napp.get('/a', (c) => c.text(''));\n"


@pytest.mark.parametrize(
    "files",
    [
        # Routes that are listed
        {"src/index.ts": HONO + "export default app;\n"},
        {"src/index.ts": HONO + "export default { fetch: (req, env) => app.fetch(req, env) };\n"},
        {"worker.ts": "import app from './app';\nexport default {\n  fetch(req, env) {},\n};\n",
         "app.ts": HONO},
        {"netlify/functions/api.ts": "import app from '../../server';\n"
         "export const handler = serverless(app);\n", "server.js": ROUTED},
        {"bin/www.js": "const http = require('http');\nconst app = require('../app');\n"
         "http.createServer(app).listen(3);\n", "app.js": ROUTED},
        # Listed as an edge function of Supabase
        {"supabase/functions/a/index.ts": "Deno.serve(() => new Response('ok'));\n"},
        # Tests and tools
        {"tests/server.ts": RAW},
        {"server.test.ts": RAW},
        {"scripts/preview.js": RAW},
        {"vite.config.ts": RAW},
        # No server
        {"netlify/functions/types.ts": "export const name = 'x';\n"},
        {"src/api.ts": "export default { fetch: (id) => get(id) };\n"},
        {"src/client.ts": "const res = await fetch(url, options);\nexport default res;\n"},
        {"server.ts": "import { createServer } from 'vite';\nawait createServer({});\n"},
        {"src/text.ts": "export const help = 'Deno.serve(handler)';\n"},
        {"public/sw.js": "self.addEventListener('fetch', (e) => e.respondWith(fetch(e.request)));\n"},  # noqa: E501
    ],
)  # fmt: skip
def test_no_note_about_other_servers(files):
    assert server_notes(files) == []


@pytest.mark.parametrize("text", ['{"type": "module"}', "{}", "not json"])
def test_vercel_functions_with_a_package_json_without_packages(text):
    (note,) = vercel_notes({"api/package.json": text, "api/send.ts": SEND})
    assert " 1 file(s) " in note


def test_vercel_functions_after_a_long_export_list():
    names = ", ".join(f"handlerNumber{n}" for n in range(60))
    (note,) = vercel_notes({"api/send.ts": f"export {{ {names}, run as POST }};\n"})
    assert " 1 file(s) " in note


def test_a_normal_app_has_no_new_notes():
    files = {
        "package.json": '{"dependencies": {"vite": "7.0.0", "@supabase/supabase-js": "2.0.0"}}',
        "src/App.tsx": '<Route path="/" element={<Home />} />',
        "src/lib/supabase.ts": "export const supabase = createClient(url, key);\n",
        "vite.config.ts": "export default defineConfig({ plugins: [react()] });\n",
    }
    assert notes(files) == []


@pytest.mark.parametrize(
    "text",
    [
        "export {\n" * 50_000,
        "export {" + " a," * 200_000 + "}",
        "'use server';\n" + "function a() {}\n" * 3_000 + "export {" + " a," * 100_000 + "};\n",
        "(a) => { 'use server';" * 3_000 + "}" * 3_000,
        "{\n'use server'\n" * 30_000,
        "export default x;\nfetch(" + " " * 200_000 + "fetch: async function " * 20_000,
        "createServer(" * 50_000 + "export {" * 50_000,
        "export * " * 50_000 + "\n" * 100_000,
    ],
)
def test_hostile_files_stay_quick(text):
    files = {**NEXT, "app/a/route.ts": text, "app/page.tsx": text, "netlify/functions/a.ts": text}
    start = time.process_time()
    javascript.check(Repo(Path(), files))
    javascript.not_checked(Repo(Path(), files))
    assert time.process_time() - start < 20


@pytest.mark.parametrize(
    "path, code, name",
    [
        ("app/a/route.ts", f"  export async function DELETE() {{\n  {DELETE}\n}}\n", "DELETE /a"),
        ("app/actions.ts", '"use strict";\n"use server";\n' + deleter("sink"), "sink"),
        ("app/a/route.ts", "  export * from '../../lib/wipe';\n", "DELETE /a"),
    ],
)
def test_listed_or_mentioned(path, code, name):
    files = {**NEXT, path: code, "lib/wipe.ts": ROUTE}
    assert name in doors(files) or notes(files)


@pytest.mark.parametrize(
    "path, code, name",
    [
        ("app/a/route.ts", "async function h() {}\n  export { h as DELETE };\n", "DELETE /a"),
        ("app/a/route.ts", "const h = 1; export { h as DELETE };\n", "DELETE /a"),
        ("app/page.tsx", "  export { default } from '../lib/wipe';\n", "/"),
        ("functions/index.js", "const f = require('firebase-functions');\n"
         "  exports.wipe = onCall(async () => {});\n", "wipe"),
    ],
)  # fmt: skip
def test_indented_exports(path, code, name):
    files = {**NEXT, path: code, "lib/wipe.ts": ROUTE + "export default function P() {}\n"}
    assert name in doors(files)
