# ruff: noqa: E501 (the code of the apps is easier to read on one line)
"""Doors of JavaScript apps: a token that is only decoded, and a promise that nobody waits for.

Both look like a login in the code, and both let everybody in. Each case has a twin that does it
right, because that one must keep its answer. All apps here are invented.
"""

import time

import pytest
from test_doors_reasons_js import (
    ACCOUNT,
    CERTAIN,
    EVERYONE,
    JWT,
    LIST,
    NO_401,
    SESSION,
    UNSURE,
    doors,
    express,
    handler,
    only,
)

READ_COOKIE = "  const token = req.cookies.get('crew')?.value;\n  if (!token) return new Response('', { status: 401 });\n"
CRATE = "  const crate = await prisma.crate.findUnique({ where: { id: (await params).id } });\n"
NOT_MINE = "  if (crate.ownerId !== claims.sub) return new Response('', { status: 404 });\n"
MINE = CRATE + NOT_MINE
ON_CREW = "  if (!crate || !onCrew(crate, String(claims.sub))) return new Response('', { status: 404 });\n"
CREW = "export function onCrew(crate, id) {\n  return crate.ownerId === id || crate.mateIds.includes(id);\n}\n"
ROW = "  const row = await prisma.membership.findFirst({ where: { yardId: (await params).id, userId: claims.sub } });\n  if (!row) return new Response('', { status: 404 });\n"
USER = "  const user = await prisma.user.findUnique({ where: { id: claims.sub } });\n"
NO_USER = "  if (!user) return new Response('', { status: 401 });\n"
NO_ROLE = "  if (user?.role !== 'captain') return new Response('', { status: 403 });\n"


def nobody_is_checked(files):
    """BREAK must not say that anybody needs an account, also not in `otherwise`."""
    door = only(files)
    said = door.opens, door.at_least, door.otherwise
    assert door.opens in (EVERYONE, UNSURE), said
    assert door.at_least in (EVERYONE, None), said
    assert door.otherwise is None, said
    assert door.opens is EVERYONE or door.why


# --- Tokens that are read without a look at the signature ---

READS = {
    "decodeJwt": ("import { decodeJwt } from 'jose';\n", "decodeJwt(token)"),
    "renamed": ("import { decodeJwt as open } from 'jose';\n", "open(token)"),
    "namespace": ("import * as jose from 'jose';\n", "jose.decodeJwt(token)"),
    "jwtDecode": ("import { jwtDecode } from 'jwt-decode';\n", "jwtDecode(token)"),
    "default import": ("import unwrap from 'jwt-decode';\n", "unwrap(token)"),
    "jwt.decode": ("import jwt from 'jsonwebtoken';\n", "jwt.decode(token)"),
    "other name": ("import tokens from 'jsonwebtoken';\n", "tokens.decode(token)"),
    "decode": ("import { decode } from 'jsonwebtoken';\n", "decode(token)"),
    "require": ("const { decode: open } = require('jsonwebtoken');\n", "open(token)"),
    "header": ("import { decodeProtectedHeader } from 'jose';\n", "decodeProtectedHeader(token)"),
    "alias": ("import { decodeJwt } from 'jose';\nconst open = decodeJwt;\n", "open(token)"),
    "by hand": ("", "JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())"),
    "with a type": ("import { decodeJwt } from 'jose';\n", "decodeJwt<Claims>(token) as Claims"),
}
VERIFIED = ("import { jwtVerify } from 'jose';\n", "(await jwtVerify(token, KEY)).payload")
USES = {
    "claims": "  if (!claims) return new Response('', { status: 401 });\n",
    "a field": "  const id = claims?.sub;\n  if (!id) return new Response('', { status: 401 });\n",
    "owner": MINE,
    "helper": CRATE + ON_CREW,
    "membership": ROW,
    "user": USER + NO_USER,
    "role of the user": USER + NO_ROLE,
    "role": "  if (claims.role !== 'captain') return new Response('', { status: 403 });\n",
    "list": CRATE
    + "  if (!crate.memberIds.includes(claims.sub)) return new Response('', { status: 403 });\n",
}


def app(read, use, helper=False):
    head, call = read
    before = "import { onCrew } from '@/lib/s';\n"
    if helper:  # another file reads the token
        lib = f"{head}export async function open(token) {{\n  const found = {call};\n  return found;\n}}\n"
        return handler(
            READ_COOKIE + "  const claims = await opened(token);\n" + USES[use],
            CREW + lib,
            before + "import { open as opened } from '@/lib/s';\n",
        )
    return handler(READ_COOKIE + f"  const claims = {call};\n" + USES[use], CREW, before + head)


@pytest.mark.parametrize("use", USES)
@pytest.mark.parametrize("read", READS)
def test_a_decoded_token_is_no_login(read, use):
    nobody_is_checked(app(READS[read], use))
    nobody_is_checked(app(READS[read], use, helper=True))


@pytest.mark.parametrize("helper", [False, True])
@pytest.mark.parametrize(
    "use, opens",
    [(use, CERTAIN if use in ("membership", "role of the user", "role", "list") else ACCOUNT) for use in USES],
)  # fmt: skip
def test_a_verified_token_is_a_login(use, opens, helper):
    files = app(VERIFIED, use, helper)
    (route,) = [path for path in files if "crates/[id]" in path]
    # The door shows things of that same crew: only then the membership counts
    files[route] = files[route].replace(
        "findMany()", "findMany({ where: { yardId: (await params).id } })"
    )
    assert only(files).opens is opens


def test_a_look_at_the_header_before_the_real_check():
    head = "import { decodeProtectedHeader, jwtVerify } from 'jose';\n"
    code = "  const { kid } = decodeProtectedHeader(token);\n"
    code += "  const { payload: claims } = await jwtVerify(token, await keyOf(kid));\n"
    assert only(handler(READ_COOKIE + code + MINE, before=head)).opens is ACCOUNT


@pytest.mark.parametrize("name", ["getSession", "getCurrentUser", "currentKeeper", "readCookie"])
def test_a_helper_with_a_good_name_that_only_decodes(name):
    lib = """import { decodeJwt } from 'jose';
export async function NAME() {
  const raw = (await cookies()).get('crew')?.value;
  if (!raw) return null;
  return decodeJwt(raw);
}
"""
    use = f"  const me = await {name}();\n" + NO_401
    before = f"import {{ {name} }} from '@/lib/s';\n"
    nobody_is_checked(handler(use, lib.replace("NAME", name), before))
    good = lib.replace("return decodeJwt(raw)", "return (await jwtVerify(raw, KEY)).payload")
    assert only(handler(use, good.replace("NAME", name), before)).opens is ACCOUNT


@pytest.mark.parametrize("field", ["user", "keeper"])
@pytest.mark.parametrize(
    "read",
    ["jwt.decode(raw)", "unwrap(raw)", "peek(raw)", "jwt.decode(raw, { complete: true }).payload"],
)
def test_middleware_that_only_decodes(field, read):
    code = f"""import {{ jwtDecode as unwrap }} from 'jwt-decode';
const peek = (raw) => jwt.decode(raw);
function gate(req, res, next) {{
  const raw = req.cookies.crew;
  if (!raw) return res.sendStatus(401);
  req.{field} = {read};
  next();
}}
const boss = (req, res, next) => (req.{field}.role === 'captain' ? next() : res.sendStatus(403));
app.get('/crates', gate, {LIST});
app.get('/sheds', gate, boss, {LIST});
"""
    for door in doors(express(code)).values():
        assert (door.opens, door.at_least, door.otherwise) == (UNSURE, EVERYONE, None), door.name
    good = doors(express(code.replace(read, "jwt.verify(raw, KEY)")))
    assert [door.opens for door in good.values()] == [ACCOUNT, CERTAIN]


def test_a_wrapper_that_only_decodes():
    lib = """import { decodeJwt } from 'jose';
export const withKeeper = (work) => async (req, ctx) => {
  const raw = req.cookies.get('crew')?.value;
  if (!raw) return new Response('', { status: 401 });
  const keeper = decodeJwt(raw);
  if (!keeper) return new Response('', { status: 401 });
  return work(req, ctx, keeper);
};
"""
    files = handler("", lib)
    files["app/api/crates/[id]/route.ts"] = (
        "import { withKeeper } from '@/lib/s';\n"
        "export const GET = withKeeper(async (req, ctx, keeper) => {\n"
        "  return Response.json(await prisma.crate.findMany({ where: { ownerId: keeper.sub } }));\n});\n"
    )
    nobody_is_checked(files)
    files["lib/s.ts"] = lib.replace("decodeJwt(raw)", "(await jwtVerify(raw, KEY)).payload")
    assert only(files).opens is ACCOUNT


# --- Promises ---

USE = "import { findKeeper, isMate, current, findCached, Desk } from '@/lib/s';\n"
LIB = (
    SESSION.replace(
        "  const raw", "  if (process.env.DEMO === '1') return { id: 'demo' };\n  const raw"
    )
    + JWT
    + """export async function isMate() {
  const me = await strictly();
  return me !== null;
}
export async function strictly() {
  const raw = (await cookies()).get('crew')?.value;
  try { return (await jwtVerify(raw, KEY)).payload; } catch { return null; }
}
export function current() { return strictly(); }
export const findCached = cache(async () => strictly());
export const desk = { async open() { return strictly(); } };
"""
)
OUT = " return new Response('', { status: 401 });\n"
FORGOTTEN = {
    "stored": f"  const me = findKeeper();\n  if (!me){OUT}",
    "in the if": f"  if (!findKeeper()){OUT}",
    "yes or no": f"  if (!isMate()){OUT}",
    "stored answer": f"  const ok = isMate();\n  if (!ok){OUT}",
    "and": f"  const ok = isMate() && true;\n  if (!ok){OUT}",
    "and in the if": f"  if (!(findKeeper() && req.url)){OUT}",
    "or": f"  if (!req.url || !isMate()){OUT}",
    "spare": f"  const me = findKeeper() ?? null;\n  if (!me){OUT}",
    "null": f"  const me = findKeeper();\n  if (me === null){OUT}",
    "undefined": f"  const me = findKeeper();\n  if (me == undefined){OUT}",
    "Boolean": f"  const ok = Boolean(isMate());\n  if (!ok){OUT}",
    "twice not": f"  const ok = !!isMate();\n  if (!ok){OUT}",
    "second name": f"  const found = findKeeper();\n  const me = found;\n  if (!me){OUT}",
    "typed": f"  const me = findKeeper() as unknown as Keeper;\n  if (!me){OUT}",
    "passed on": f"  const me = current();\n  if (!me){OUT}",
    "cached": f"  const me = findCached();\n  if (!me){OUT}",
    "own file": f"  const me = mine();\n  if (!me){OUT}",
}
LOCAL = USE + "const mine = async () => { return await findKeeper(); };\n"


@pytest.mark.parametrize("spelling", FORGOTTEN)
def test_a_promise_is_always_true(spelling):
    files = handler(FORGOTTEN[spelling], LIB, LOCAL)
    if "req.url" in FORGOTTEN[spelling]:  # there is one more condition, so this one can refuse
        nobody_is_checked(files)
    else:
        assert only(files).opens is EVERYONE


@pytest.mark.parametrize("call", ["current()", "strictly()", "findCached()"])
def test_an_answer_that_nobody_looks_at(call):
    nobody_is_checked(handler(f"  await {call};\n", LIB, USE.replace("Desk", "Desk, strictly")))


@pytest.mark.parametrize("spelling", FORGOTTEN)
def test_the_same_with_await(spelling):
    code = FORGOTTEN[spelling]
    for call in ("findKeeper()", "isMate()", "current()", "findCached()", "mine()"):
        code = code.replace(call, f"(await {call})")
    # findKeeper and mine have a second way in, the others don't
    opens = UNSURE if "findKeeper" in code or "mine" in code else ACCOUNT
    door = only(handler(code, LIB, LOCAL))
    assert door.opens is opens
    assert ACCOUNT in (door.opens, door.otherwise)


@pytest.mark.parametrize(
    "code",
    [
        f"  const {{ sub }} = findKeeper();\n  if (!sub){OUT}",
        f"  const {{ sub: me }} = current();\n  if (!me){OUT}",
        f"  const me = findKeeper();\n  if (!me.sub){OUT}",
        f"  const me = findKeeper();\n  if (me?.role !== 'captain'){OUT}",
        f"  const me = current();\n  const crate = await prisma.crate.findUnique({{ where: {{ id: params.id }} }});\n  if (crate.ownerId !== me.sub){OUT}",
        f"  const me = findKeeper();\n  const user = await prisma.user.findUnique({{ where: {{ id: me.sub }} }});\n  if (!user){OUT}",
    ],
)
def test_a_promise_has_no_fields(code):
    """These checks are broken: BREAK can't promise anything about who gets through."""
    nobody_is_checked(handler(code, LIB, USE))


@pytest.mark.parametrize(
    "code",
    [
        f"  const asked = current();\n  const me = await asked;\n  if (!me){OUT}",
        f"  const [me, crate] = await Promise.all([current(), params]);\n  if (!me){OUT}",
        f"  const me = await current().catch(() => null);\n  if (!me){OUT}",
        f"  const {{ sub }} = await current();\n  if (!sub){OUT}",
        f"  let me = null;\n  me = await current();\n  if (!me){OUT}",
    ],
)
def test_a_promise_that_somebody_waits_for(code):
    assert only(handler(code, LIB, USE)).opens is ACCOUNT


def test_a_promise_in_middleware():
    code = f"""async function find(req) {{
  try {{ return jwt.verify(req.cookies.t, KEY); }} catch {{ return null; }}
}}
async function gate(req, res, next) {{
  const user = find(req);
  if (!user) return res.sendStatus(401);
  req.user = user;
  next();
}}
app.get('/crates', gate, {LIST});
"""
    nobody_is_checked(express(code))
    assert only(express(code.replace("= find(", "= await find("))).opens is ACCOUNT


def test_a_helper_that_does_not_wait():
    lib = (
        LIB
        + "export async function needKeeper() {\n  const me = strictly();\n  if (!me) throw new Error('401');\n  return me;\n}\n"
    )
    code, use = "  await needKeeper();\n", "import { needKeeper } from '@/lib/s';\n"
    nobody_is_checked(handler(code, lib, use))
    good = lib.replace("const me = strictly()", "const me = await strictly()")
    assert only(handler(code, good, use)).opens is ACCOUNT


@pytest.mark.parametrize(
    "code",
    [
        f"  const me = WAIT getServerSession(options);\n  if (!me){OUT}",
        f"  const me = WAIT auth.api.getSession({{ headers: req.headers }});\n  if (!me){OUT}",
        READ_COOKIE + f"  const claims = WAIT jwtVerify(token, KEY);\n  if (!claims){OUT}",
        READ_COOKIE + "  WAIT jwtVerify(token, KEY);\n",
    ],
)
def test_checks_from_packages_need_an_await_too(code):
    nobody_is_checked(handler(code.replace("WAIT ", "")))
    assert only(handler(code.replace("WAIT", "await"))).opens is ACCOUNT


@pytest.mark.parametrize(
    "use",
    [
        "  requireRole(claims, 'captain');\n",
        "  await mustBe({ user: claims, role: 'captain' });\n",
        "  if (!isBoss(claims)) return new Response('', { status: 403 });\n",
        "  const { data: row } = await db.from('profiles').select('role').eq('id', claims.sub).single();\n"
        "  if (row.role !== 'captain') return new Response('', { status: 403 });\n",
    ],
)
def test_a_helper_gets_a_decoded_token(use):
    helpers = """async function mustBe({ user, role }) {
  if (user.role !== role) throw new Error('403');
}
const isBoss = (user) => user.role === 'captain';
"""
    for (head, call), check in ((READS["decodeJwt"], nobody_is_checked), (VERIFIED, None)):
        files = handler(READ_COOKIE + f"  const claims = {call};\n" + use, before=head + helpers)
        if check:
            check(files)
        else:
            assert only(files).opens is CERTAIN


def test_a_wrapper_that_only_decodes_and_an_owner():
    lib = """export const withKeeper = (work) => async (req, ctx) => {
  const raw = req.cookies.get('crew')?.value;
  const user = READ;
  if (!user) return new Response('', { status: 401 });
  return work(req, ctx, user);
};
"""
    code = CRATE + "  if (crate.ownerId !== user.sub) return new Response('', { status: 404 });\n"
    files = handler("", lib.replace("READ", "jwt.decode(raw)"))
    files["app/api/crates/[id]/route.ts"] = (
        "import { withKeeper } from '@/lib/s';\n"
        f"export const GET = withKeeper(async (req, ctx, user) => {{\n{code}  return Response.json(crate);\n}});\n"
    )
    nobody_is_checked(files)
    files["lib/s.ts"] = lib.replace("READ", "jwt.verify(raw, KEY)")
    assert only(files).opens is ACCOUNT


def test_many_names_for_one_promise_stay_quick():
    names = "".join(f"  const a{n + 1} = a{n} as Keeper;\n" for n in range(3_000))
    files = handler("  const a0 = current();\n" + names + f"  if (!a3000){OUT}" * 300, LIB, USE)
    start = time.process_time()
    nobody_is_checked(files)
    assert time.process_time() - start < 10


def test_many_aliases_of_decode_stay_quick():
    names = "".join(f"const f{n + 1} = f{n};\n" for n in range(3_000))
    calls = "".join(f"  if (!f{n}(token)){OUT}" for n in range(3_000))
    start = time.process_time()
    only(handler(READ_COOKIE + calls, before="const f0 = decodeJwt;\n" + names))
    assert time.process_time() - start < 10
