# ruff: noqa: E501 (each example of code stays on one line)
"""Mongoose, Firestore, TanStack Start and Fastify: many ways to write the same mistake.

Each test has code with a mistake, and similar code without it. The Semgrep rules for these apps
are tested in commerce/t04-t05-new-app-kinds and input/t10-tanstack-start.
"""

import json
import time
from pathlib import Path

import pytest

from breaksec import semgrep_runner
from breaksec.checks.auth import t01_admin, t02_object_owner, t08_self_assigned_role
from breaksec.checks.commerce import t06_paid, t06_webhooks, t07_redemptions
from breaksec.checks.input import t12_uploads
from breaksec.checks.secrets import t03_signing_secrets, t14_firebase
from breaksec.models import Label, Repo

START, VITE = ({"dependencies": {name: "1"}} for name in ("@tanstack/react-start", "vite"))
EXPRESS = {"dependencies": {"express": "4"}}


def run(module, code, path="server.js", package=EXPRESS, **more):
    files = {path: code, "package.json": json.dumps(package)}
    files |= {name.replace("__", "."): text for name, text in more.items()}
    return module.check(Repo(Path(), files))


def lines(module, code, path="server.js", package=EXPRESS, **more):
    return [f.line for f in run(module, code, path, package, **more) if f.path == path]


def route(body, start='app.post("/x/:id", requireUser, async (req, res) => {'):
    return f"const app = express();\n{start}\n{indent(body)}\n}});\n"


def indent(body):
    """As in formatted code. What starts at the beginning of a line is a new declaration."""
    return "\n".join("  " + line for line in body.split("\n"))


# --- Threat 2: whose object is it? ---

OWNED = [
    "const o = await Order.findOne({ _id: req.params.id, user: req.session.userId });",
    "const o = await Order.findById(req.params.id); if (!o.user.equals(req.user._id)) return;",
    "const o = await Order.findById(req.params.id);\nif (String(o.user) !== req.user.id) return;",
    "await Order.findByIdAndUpdate(req.user.id, { note: req.body.note });",
    "const p = await Product.findById(req.params.id); res.json(p);",
    'const u = await User.findById(req.params.id).select("username avatar"); res.json(u);',
    'const s = await db.collection("orders").doc(req.params.id).get();\n'
    "if (s.data().userId !== res.locals.uid) return res.status(404).end();",
    'const s = await db.collection("users").doc(req.uid).collection("notes").doc(req.params.id).get();',
    'const s = await db.collection("loginCodes").doc(String(req.body.email)).get();',
    'const { rows } = await pool.query("SELECT price_cents FROM rooms WHERE id = $1", [req.params.id]);',
    'const { rows } = await pool.query("select u.name, u.avatar_url from users u where id = $1", '
    "[req.params.id]);",
    'const { rows } = await pool.query("SELECT * FROM rooms WHERE id = $1", [req.params.id]);\n'
    "const total = rows[0].price * 2;",
]
OPEN = [
    "const o = await Order.findById(req.params.id);\nres.json(o);",
    "const o = await Order.findOne({ _id: req.params.id });\nres.json(o);",
    "await Note.findByIdAndUpdate(req.params.id, { text: req.body.text });",
    "await Note.findByIdAndDelete(req.params.id);",
    "await Note.updateOne({ _id: req.params.id }, { $set: { text: req.body.text } });",
    "await Note.deleteOne({ _id: req.params.id });",
    'const s = await db.collection("bookings").doc(req.params.id).get();\nres.json(s.data());',
    'await admin.firestore().collection("notes").doc(req.params.id).delete();',
    'const { rows } = await pool.query("SELECT name, email FROM users WHERE id = $1", [req.params.id]);',
    'const { rows } = await pool.query("SELECT name FROM patients WHERE id = $1", [req.params.id]);',
    'const { rows } = await pool.query("SELECT price FROM orders WHERE id = $1", [req.params.id]);',
]


@pytest.mark.parametrize("body", OWNED)
def test_an_owner_check_or_public_data(body):
    assert lines(t02_object_owner, route(body)) == []


@pytest.mark.parametrize("body", OPEN)
def test_somebody_elses_object(body):
    assert lines(t02_object_owner, route(body)) == [3]


def test_a_saved_reference_is_reported_where_it_is_read():
    body = 'const ref = db.collection("orders").doc(req.params.id);\nconst s = await ref.get();'
    assert lines(t02_object_owner, route(body)) == [4]


STORAGE = (
    "export const storage = {\n  async getNote(id) { return db.select().from(notes)"
    ".where(eq(notes.id, id)); },\n  async drop(id) { await db.delete(notes).where(eq(notes.id, id)); },\n"
    '  async markPaid(id) { await db.update(orders).set({ status: "paid" }).where(eq(orders.id, id)); },\n};\n'
)


def test_a_route_that_calls_helpers_is_reported_once_at_the_route():
    code = 'import { storage } from "./storage";\n' + route(
        "const n = await storage.getNote(req.params.id);\nawait storage.drop(req.params.id);"
    )
    assert lines(t02_object_owner, code, storage__ts=STORAGE) == [3]
    # Threat 6 speaks for both, so both must point at the same line.
    code = 'import { storage } from "./storage";\n' + route(
        "await storage.markPaid(req.params.id);"
    )
    assert lines(t02_object_owner, code, storage__ts=STORAGE) == [4]
    assert lines(t06_paid, code, storage__ts=STORAGE) == [4]


# --- Threat 6: paid without proof ---


@pytest.mark.parametrize(
    "body, line",
    [
        ('await Order.updateOne({ _id: id }, { status: "paid" });', 3),
        ('await Order.findByIdAndUpdate(id, { $set: { paymentStatus: "paid" } });', 3),
        ('const o = await Order.findOne({ _id: id, user: u });\no.status = "paid";\nawait o.save();', 5),
        ('await db.collection("orders").doc(id).update({ status: "paid" });', 3),
        ('await db.collection("orders").updateOne({ _id: id }, { $set: { paid: true } });', 3),
        ('const ref = db.collection("orders").doc(id);\nawait ref.set({ paid: true }, { merge: true });', 4),
        ('const o = await Order.findById(id);\nif (o.status === "completed") return;\n'
         'await Order.updateOne({ _id: id }, { status: "paid" });', 5),
    ],
)  # fmt: skip
def test_paid_without_proof(body, line):
    assert lines(t06_paid, route(body)) == [line]


@pytest.mark.parametrize(
    "body",
    [
        "const s = await stripe.checkout.sessions.retrieve(req.body.s);\n"
        'if (s.payment_status !== "paid") return;\nawait Order.updateOne({ _id: id }, { status: "paid" });',
        'await Order.create({ user: req.user.id, status: "pending" });',
        'const o = await Order.findById(id);\no.status = "cancelled";\nawait o.save();',
        'await Post.updateOne({ _id: id }, { premium: true });',
    ],
)  # fmt: skip
def test_paid_with_proof_or_not_paid(body):
    assert lines(t06_paid, route(body)) == []


TICKETS = (
    'import { doc, updateDoc } from "firebase/firestore";\nexport default function Thanks() {\n'
    "  useEffect(() => {\n    REF\n  }, []);\n}\n"
)
RULES = (
    "service cloud.firestore { match /databases/{database}/documents {\n"
    "  match /tickets/{id} { allow update: if CONDITION; }\n}}\n"
)
OWNER = "request.auth.uid == resource.data.ownerId"
UPDATE = 'updateDoc(doc(db, "tickets", id), { status: "paid" });'


@pytest.mark.parametrize(
    "code, condition, count",
    [
        (UPDATE, OWNER, 1),
        ('updateDoc(doc(db, `tickets/${id}`), { status: "paid" });', OWNER, 1),
        ('const ref = doc(db, "tickets", id); updateDoc(ref, { paid: true });', OWNER, 1),
        ('setDoc(doc(collection(db, "tickets"), id), { status: "paid" }, { merge: true });', OWNER, 1),
        (UPDATE, "request.auth.token.admin == true", 0),
        (UPDATE, "false", 0),
        (UPDATE, OWNER + " && request.resource.data.diff(resource.data).affectedKeys()"
         ".hasOnly(['name'])", 0),
        ('updateDoc(doc(db, "tickets", id), { status: "seen" });', OWNER, 0),
    ],
)  # fmt: skip
def test_browser_marks_a_firestore_ticket_as_paid(code, condition, count):
    rules = RULES.replace("CONDITION", condition)
    more = {"firestore.rules": rules}
    found = lines(t06_paid, TICKETS.replace("REF", code), "src/T.tsx", VITE, **more)
    assert found == [4] * count


HANDLER = "async ({ request }) => {\n  const event = await CHECK;\n  if (event.type === "
HANDLER += '"checkout.session.completed") { await save(event); }\n}'


@pytest.mark.parametrize(
    "file",
    [
        'export const Route = createFileRoute("/api/hook")({ server: { handlers: {\nPOST: HANDLER } } });',
        'export const Route = createFileRoute("/api/hook")({ server: { handlers: ({ createHandlers }) =>'
        " createHandlers({\nPOST: { handler: HANDLER } }) } });",
        'export const ServerRoute = createServerFileRoute("/api/hook").methods({\nPOST: HANDLER });',
    ],
)
def test_tanstack_webhooks(file):
    file = file.replace("HANDLER", HANDLER)
    checked = "stripe.webhooks.constructEventAsync(await request.text(), signature, secret)"
    bad, good = file.replace("CHECK", "request.json()"), file.replace("CHECK", checked)
    assert lines(t06_webhooks, bad, "src/routes/hook.ts", START) == [2]
    assert lines(t06_webhooks, good, "src/routes/hook.ts", START) == []


def test_tanstack_server_routes_and_functions():
    call = 'supabaseAdmin.from("orders").select("*").eq("id", params.id).single()'
    code = (
        'export const Route = createFileRoute("/api/orders/$id")({ server: {\n  MIDDLEWARE handlers: {\n'
        f"    GET: async ({{ params, context }}) => {{\n      const {{ data }} = await {call};\n"
        "      return Response.json(data);\n    } } } });\n"
    )
    path = "src/routes/api/orders.$id.ts"
    assert lines(t02_object_owner, code.replace("MIDDLEWARE", ""), path, START) == [4]
    owned = code.replace('"id", params.id)', '"id", params.id).eq("user_id", context.userId)')
    assert lines(t02_object_owner, owned.replace("MIDDLEWARE", ""), path, START) == []
    admin = code.replace("MIDDLEWARE", "middleware: [requireAdmin],").replace(
        "/api/", "/api/admin/"
    )
    path = "src/routes/api/admin/orders.ts"
    assert lines(t01_admin, admin, path, START) == lines(t02_object_owner, admin, path, START) == []
    assert lines(t01_admin, admin.replace("middleware: [requireAdmin],", ""), path, START) == [1]
    paid = (
        "export const confirm = createServerFn().validator((d) => d).handler(async ({ data }) => {\n"
        'await supabaseAdmin.from("orders").update({ status: "paid" }).eq("id", data.id);\n});\n'
    )
    assert lines(t06_paid, paid, "src/lib/a.functions.ts", START) == [2]


# --- Threat 7: once only ---

READ = 'const { data: old } = await db.from("perk_claims").select("id").eq("perk_id", id);\n'


@pytest.mark.parametrize(
    "body, line",
    [
        (READ + 'await db.from("perk_claims").insert({ perk_id: id });', 4),
        ("const used = await Redemption.findOne({ code: id });\nawait Redemption.create({ code: id });", 4),
        ("const c = await Coupon.findOne({ code });\nawait Coupon.updateOne({ _id: c._id }, { $inc: { uses: 1 } });", 4),
        ("const c = await Promo.findOne({ code });\nif (c.used) return;\nc.used = true;\nawait c.save();", 6),
        ("const c = await GiftCard.findOne({ code });\nc.usedBy.push(req.user.id);\nawait c.save();", 5),
        ('const ref = db.collection("vouchers").doc(code);\nconst v = await ref.get();\n'
         "await ref.update({ used: true });", 5),
        ('const q = await db.collection("redemptions").where("code", "==", code).get();\n'
         'await db.collection("redemptions").add({ code, uid });', 4),
    ],
)  # fmt: skip
def test_can_be_redeemed_twice(body, line):
    assert lines(t07_redemptions, route(body)) == [line]


@pytest.mark.parametrize(
    "body",
    [
        READ.replace("perk_claims", "perks")
        + 'await db.from("insurance_claims").insert({ perk_id: id });',
        'await db.from("claims").insert({ text: req.body.text });',
        "await Coupon.updateOne({ code, used: false }, { $set: { used: true } });",
        "await Coupon.findOneAndUpdate({ code, usedBy: { $ne: uid } }, { $push: { usedBy: uid } });",
        "try { await Redemption.create({ code: id }); } catch (e) { if (e.code === 11000) return; }",
        'const ref = db.collection("vouchers").doc(code);\nawait db.runTransaction(async (tx) => {\n'
        "const v = await tx.get(ref); if (v.data().used) return;\ntx.update(ref, { used: true });\n});",
        'await db.collection("redemptions").doc(`${code}_${uid}`).create({ code, uid });',
    ],
)
def test_can_be_redeemed_once(body):
    assert lines(t07_redemptions, route(body)) == []


@pytest.mark.parametrize(
    "rule, found",
    [
        ("", [4]),
        ("redemptionSchema.index({ code: 1, user: 1 }, { unique: true });", []),
        ("redemptionSchema.index({ code: 1 });", [4]),
    ],
)
def test_a_unique_rule_in_a_mongoose_schema(rule, found):
    models = (
        "const userSchema = new Schema({ email: { type: String, unique: true } });\n"
        "const redemptionSchema = new mongoose.Schema({ code: String, user: String });\n"
        f'{rule}\nmongoose.model("User", userSchema);\nmongoose.model("Redemption", redemptionSchema);\n'
    )
    body = "const u = await Redemption.findOne({ code });\nawait Redemption.create({ code });"
    assert lines(t07_redemptions, route(body), models__js=models) == found


# --- Threat 8 ---


@pytest.mark.parametrize(
    "body, found",
    [
        ("await User.findByIdAndUpdate(req.user.id, req.body);", [3]),
        ("await User.updateOne({ _id: req.user.id }, { $set: req.body });", [3]),
        ("await User.findByIdAndUpdate(req.user.id, { role: req.body.role });", [3]),
        ('await db.collection("users").doc(req.uid).update(req.body);', [3]),
        ("await User.findByIdAndUpdate(req.user.id, { name: req.body.name });", []),
        (
            'await db.collection("users").doc(req.uid).set({ name: req.body.name, role: "user" });',
            [],
        ),
    ],
)
def test_role_from_the_request(body, found):
    assert lines(t08_self_assigned_role, route(body)) == found


# --- Threat 1: a browser page with Firestore ---


@pytest.mark.parametrize(
    "code, condition, found",
    [
        ('onSnapshot(collection(db, "pledges"), show)', "request.auth != null", [2]),
        ('getDocs(query(collection(db, "pledges"), orderBy("x")))', "true", [2]),
        ('db.collection("pledges").get()', "request.auth != null", [2]),
        ('deleteDoc(doc(db, "pledges", id))', "request.auth != null", [2]),
        ('getDocs(collection(db, "pledges"))', "request.auth.token.admin == true", []),
        ('getDocs(collection(db, "pledges"))', "isAdmin()", []),
        ('getDoc(doc(db, "pledges", user.uid))', "request.auth != null", []),
        ('getDocs(collection(db, "somethingElse"))', "request.auth != null", []),
    ],
)
def test_admin_page_with_open_firestore_data(code, condition, found):
    rules = (
        "service cloud.firestore { match /databases/{database}/documents {\n"
        "  function isAdmin() { return get(/databases/$(database)/documents/users/$(request.auth.uid))"
        ".data.role == 'admin'; }\n"
        f"  match /pledges/{{id}} {{ allow read, write: if {condition}; }}\n}}}}\n"
    )
    page = (
        f"const a = 1;\nexport default function AdminPledges() {{\n  {code};\n  return <p />;\n}}\n"
    )
    more = {"firestore.rules": rules}
    assert lines(t01_admin, page, "src/AdminPledges.tsx", VITE, **more) == found


def test_a_start_page_is_reported_at_its_component():
    page = (
        'export const Route = createFileRoute("/admin")({\n  component: AdminPage,\n});\n\n'
        'function AdminPage() {\n  supabase.from("orders").select("*");\n}\n'
    )
    sql = {"supabase/migrations/1.sql": "create table public.orders (id int);"}
    assert lines(t01_admin, page, "src/routes/admin.tsx", START, **sql) == [5]


# --- Threat 3: signing secrets ---


@pytest.mark.parametrize(
    "code",
    [
        'const JWT_SECRET = "notes-app-2024-secret";',
        "export const sessionSecret: string = 'keyboard cat';",
        'app.use(session({\n  resave: false, secret: "keyboard cat" }));',
        'const t = jwt.sign({ id: user.id }, "s3cr3t-of-mine", { expiresIn: "7d" });',
        'await app.register(fastifyJwt, { secret: "supersecret" });',
        'const secret = "supersecret";\njwt.verify(token, secret);',
        'const JWT_SECRET = new TextEncoder().encode("supersecret");',
        'app.use(cookieParser("supersecret"));',
        'const config = { jwtSecret: "supersecret" };',
    ],
)
def test_signing_secret_in_code(code):
    (finding,) = run(t03_signing_secrets, code)
    assert finding.label is Label.DETECT_ONLY
    assert "supersecret" not in finding.message + finding.guidance


FALLBACKS = [
    'const JWT_SECRET = process.env.JWT_SECRET || "dev";',
    'app.use(session({ secret: process.env.SESSION_SECRET ?? "change-me" }));',
    'jwt.sign(user, process.env.JWT_SECRET || "your-secret-key");',
]


def test_a_placeholder_works_as_a_secret():
    (finding,) = run(t03_signing_secrets, 'const JWT_SECRET = "your-secret-key";')
    assert finding.label is Label.DETECT_ONLY


def test_large_repos_do_not_skip_server_functions():
    code = "createServerFn().handler(({ data }) => db.insert(orders).values({ total: data.total }))"
    assert semgrep_runner.may_have_amounts(code)


@pytest.mark.parametrize("code", FALLBACKS)
def test_signing_secret_as_a_fallback(code):
    (finding,) = run(t03_signing_secrets, code)
    assert finding.label is Label.MANUAL_CHECK


@pytest.mark.parametrize(
    "code",
    [
        "const JWT_SECRET = process.env.JWT_SECRET;",
        "const JWT_SECRET = process.env.JWT_SECRET!;",
        'const JWT_SECRET = requireEnv("JWT_SECRET");',
        'const JWT_SECRET = "JWT_SECRET";',
        'const JWT_SECRET = process.env["JWT_SECRET"];',
        'const JWT_SECRET = process.env.JWT_SECRET || "";',
        'const secret = "a riddle for the player";',
        'const labels = { secret: "Secret", password: "Password" };',
        'if (mode === "x") { jwt.sign(user, key, { algorithm: "RS256" }); }',
        'jwt.verify(token, publicKey, { issuer: "me" });',
        '// const JWT_SECRET = "notes-app-2024-secret";',
        'const AUTH_TOKEN_KEY = "auth_token"; localStorage.getItem(AUTH_TOKEN_KEY);',
        "function sign(jwtSecret: string) { return jwt.sign({}, jwtSecret); }",
    ],
)
def test_no_signing_secret(code):
    assert run(t03_signing_secrets, code) == []


# --- Threat 12: streams and forms in server functions ---

FASTIFY = "app.register(multipart{});\napp.post('/a', async (request, reply) => {{\n{}\n}});\n"
SAVE = "await pipeline(file.file, createWriteStream(path));"
LIMIT = ", { limits: { fileSize: 5_000_000 } }"


@pytest.mark.parametrize(
    "options, body, found",
    [
        ("", "const file = await request.file();\n" + SAVE, [4]),
        ("", "const file = await req.file();\nfile.file.pipe(fs.createWriteStream(path));", [4]),
        ("", "for await (const file of request.files()) {\n" + SAVE + "}", [4]),
        ("", "const file = await request.file();\nconst out = createWriteStream(p);\nfile.file.pipe(out);", [5]),
        ("", "const file = await request.file();\nawait writeFile(p, await file.toBuffer());", [4]),
        (LIMIT, "const file = await request.file();\n" + SAVE, []),
        ("", "const file = await request.file({ limits: { fileSize: 1000 } });\n" + SAVE, []),
        ("", "const file = await request.file();\nif (!TYPES.includes(file.mimetype)) return;\n" + SAVE, []),
        ("", "await pipeline(report, createWriteStream(path));", []),
        ("", "const files = await request.saveRequestFiles();\nfor (const f of files) {\n"
         "await rename(f.filepath, p);\n}", [5]),
    ],
)  # fmt: skip
def test_fastify_uploads(options, body, found):
    assert lines(t12_uploads, FASTIFY.format(options, indent(body))) == found


@pytest.mark.parametrize("limits, found", [("", [3]), (", limits: { fileSize: 9 }", [])])
def test_busboy(limits, found):
    code = (
        f"app.post('/a', (req, res) => {{ const bb = busboy({{ headers: req.headers{limits} }});\n"
        "bb.on('file', (name, file, info) => {\nfile.pipe(fs.createWriteStream(path));\n"
        "}); req.pipe(bb); });\n"
    )
    assert lines(t12_uploads, code) == found


@pytest.mark.parametrize(
    "validator, body, found",
    [
        ("(form: FormData) => form", 'const file = data.get("file") as File;', [4]),
        ("(d) => { if (!(d instanceof FormData)) throw new Error(); return d }", 'const file = data.get("f");', [4]),
        ("z.object({ image: z.string() })", 'const file = Buffer.from(data.image, "base64");', [4]),
        ("(form: FormData) => form",
         'const file = data.get("file"); if (file.size > 9 || !OK.includes(file.type)) throw 1;', []),
        ("z.object({ id: z.string() })", "const file = makeReport(data.id);", []),
    ],
)  # fmt: skip
def test_uploads_in_a_server_function(validator, body, found):
    code = (
        f"export const up = createServerFn().inputValidator({validator})\n"
        f"  .handler(async ({{ data }}) => {{\n{indent(body)}\n"
        '  await supabaseAdmin.storage.from("a").upload(path, file);\n});\n'
    )
    assert lines(t12_uploads, code, "src/lib/up.functions.ts", START) == found


# --- Threat 14: how sure is BREAK? ---


@pytest.mark.parametrize(
    "rule, label",
    [
        ("match /cheers/{id} { allow read: if true; }", Label.MANUAL_CHECK),
        ("match /users/{id} { allow read: if true; }", Label.DETECT_ONLY),
        ("match /cheers/{id} { allow read, write: if true; }", Label.DETECT_ONLY),
        ("match /{all=**} { allow read: if true; }", Label.DETECT_ONLY),
        ("match /pledges/{id} { allow create: if true; }", Label.DETECT_ONLY),
        ("match /pledges/{id} { allow create: if request.resource.data.keys().hasOnly(['a']); }",
         Label.MANUAL_CHECK),
        ("match /pledges/{id} { allow update: if request.resource.data.keys().hasOnly(['a']); }",
         Label.DETECT_ONLY),
    ],
)  # fmt: skip
def test_firestore_labels(rule, label):
    text = f"service cloud.firestore {{ match /databases/{{d}}/documents {{\n{rule}\n}}}}\n"
    found = t14_firebase.check(Repo(Path(), {"firestore.rules": text}))
    assert [f.label for f in found] == [label]


# --- Speed ---

CHECKS = (t01_admin, t02_object_owner, t08_self_assigned_role, t06_paid, t06_webhooks)
CHECKS += (t07_redemptions, t12_uploads, t03_signing_secrets)


@pytest.mark.parametrize(
    "unit",
    [
        "const r = doc(db, 'a', r);\n",
        "db.collection('a').doc(",
        "x.collection('a').doc(b).get();\n",
        "a.update(doc(db, 'b', c), { d: 1 });\n",
        "x.save();\n",
        "const x = await Coupon.findOne(y); x.used = true; x.save();\n",
        "Order.updateOne({ $inc: { a: 1 } }, { $set: { b: 1 } });\n",
        "createFileRoute('/a')({ server: { handlers: { POST: async () => {} } } });\n",
        "createFileRoute(handlers: {",
        "mongoose.model('A', aSchema); aSchema.index({ unique: true });\n",
        "session({ secret: ",
        "jwt.sign(a, ",
        "pipeline(file, createWriteStream(a));\n",
        "const JWT_SECRET = 'a'; ",
        "SECRET_JWT_",
    ],
)
def test_hostile_files_are_quick(unit):
    text = "import express from 'express'; const app = express();\n" + unit * (
        1_000_000 // len(unit)
    )
    files = {"server.ts": text, "package.json": json.dumps(EXPRESS)}
    for check in CHECKS:
        start = time.process_time()
        check.check(Repo(Path(), files))
        assert time.process_time() - start < 8, check.__name__
