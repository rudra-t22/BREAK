"""Routes that are registered by a call: Express, Hono and Fastify."""

import time
from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin, t02_object_owner, t08_self_assigned_role
from breaksec.checks.auth._routes import Routes
from breaksec.checks.auth._t01_access import Access, Level
from breaksec.models import Repo

APP = 'import express from "express";\nconst app = express();\n'
CHECKS = (t01_admin, t02_object_owner, t08_self_assigned_role)


def routes_of(files):
    return Routes(Access(Repo(Path(), files)))


def found(code, **files):
    others = {f"{name}.ts": text for name, text in files.items()}
    repo = Repo(Path(), {"index.ts": APP + code, **others})
    return sorted(f.rule_id.removeprefix("breaksec.") for c in CHECKS for f in c.check(repo))


@pytest.mark.parametrize(
    "code, expected",
    [
        ('app.get("/api/x", (req, res) => {});', [("GET", "/api/x")]),
        ('app.route("/x").get(a).post(b);', [("GET", "/x"), ("POST", "/x")]),
        ('const h = new Hono().basePath("/api").get("/a", (c) => 1);', [("GET", "/api/a")]),
        ('app.get("trust proxy");', []),
        ('axios.get("/api/x", config); cache.get("/x", 1);', []),
        (
            'const r = express.Router();\nr.get("/x", h);\napp.use("/admin", r);',
            [("GET", "/admin/x")],
        ),
        (
            'app.register(async (admin) => { admin.get("/x", h) }, { prefix: "/admin" });',
            [("GET", "/admin/x")],
        ),
    ],
)
def test_method_and_full_path(code, expected):
    assert [(r.method, r.url) for r in routes_of({"a.ts": APP + code}).all] == expected


@pytest.mark.parametrize(
    "guard, level",
    [
        ("requireAdmin", Level.ADMIN),
        ('requireRole("admin")', Level.ADMIN),
        ('checkAuth("admin")', Level.ADMIN),
        ("isAuthenticated", Level.SIGNED_IN),
        ('passport.authenticate("jwt")', Level.SIGNED_IN),
        ("[isAuthenticated, adminOnly]", Level.ADMIN),
        ("adminLimiter", Level.NONE),
        ('cors({ origin: "https://admin.example.com" })', Level.NONE),
        ("(req, res, next) => { if (!req.user.isAdmin) return res.status(403); next() }", 4),
        ('(req, res, next) => { if (req.headers["x-role"] !== "admin") return res.end() }', 3),
        ("(req, res, next) => { console.log(req.url); next() }", Level.NONE),
    ],
)
def test_middleware(guard, level):
    for code in (
        f'app.get("/admin/x", {guard}, (req, res) => {{}});',
        f'app.use("/admin", {guard});\napp.get("/admin/x", (req, res) => {{}});',
    ):
        routes = routes_of({"index.ts": APP + code})
        assert routes.guard_level(routes.all[0]) == level


def test_middleware_counts_only_for_later_routes_below_its_path():
    route = 'app.get("/api/admin/x", (req, res) => {});\n'
    assert found(f"app.use(requireAdmin);\n{route}") == []
    assert found(f'app.use("/api", requireAdmin);\n{route}') == []
    assert found(f"{route}app.use(requireAdmin);") == ["t01.admin-without-check"]
    assert found(f'app.use("/other", requireAdmin);\n{route}') == ["t01.admin-without-check"]


def test_a_guard_is_not_the_routes_below_it():
    guard = "const check = (req, res, next) => {\n  next();\n};\n"
    routes = (
        'app.get("/admin/a", check, (req, res) => {});\n'
        'app.get("/admin/b", (req, res) => { if (!req.user.isAdmin) return res.status(403); });'
    )
    assert found(guard + routes) == ["t01.admin-without-check"]


def test_pages_and_questions_about_yourself_are_open():
    assert found('app.get("/admin", (req, res) => { res.sendFile("admin.html"); });') == []
    assert found('app.get("/api/admin/me", (req, res) => { res.json(req.user); });') == []
    assert found('app.post("/api/admin/login", (req, res) => { res.json(1); });') == []
    assert found('app.get("/admin/x", somewhereElse);') == []


NOTE = "const note = await prisma.note.findUnique({ where: { id: req.params.id } });"


@pytest.mark.parametrize(
    "check, expected",
    [
        ("", 1),
        ("if (!note) return res.sendStatus(404);", 1),
        ("if (req.user.plan === 'free') return;", 1),
        ("if (note.userId !== req.user.id) return res.sendStatus(404);", 0),
        ("if (note.userId !== req.session.userId) return res.sendStatus(404);", 0),
        ("if (note.userId !== (req.user as any).id) return res.sendStatus(404);", 0),
        ("if (!note.owner.equals(req.user._id)) return;", 0),
        ("const me = req.user.claims.sub; if (note.userId !== me.id) return;", 0),
    ],
)
def test_owner_checks(check, expected):
    code = f'app.get("/notes/:id", async (req, res) => {{ {NOTE}\n{check}\nres.json(note); }});'
    assert len(found(code)) == expected


@pytest.mark.parametrize(
    "call, expected",
    [
        ('pool.query("select * from notes where id = $1", [req.params.id])', 1),
        ('db.prepare("DELETE FROM notes WHERE id = ?").run(req.params.id)', 1),
        ("sql`select * from notes where id = ${req.params.id}`", 1),
        ('pool.query("select * from notes where id = $1", [note.id])', 0),
        ('pool.query("select * from products where id = $1", [req.params.id])', 0),
        ('pool.query("select * from notes where user_id=$1 and id=$2", [me, req.params.id])', 0),
        ("sql`update notes set a = 1 where id = ${req.params.id} and user_id = ${req.user.id}`", 0),
    ],
)
def test_sql(call, expected):
    code = f'app.get("/notes/:id", async (req, res) => {{ res.json(await {call}); }});'
    assert len(found(code)) == expected


def test_helpers_are_followed_one_step():
    code = (
        'import { getNote } from "./notes.js";\n'
        'app.get("/notes/:id", async (req, res) => { res.json(await getNote(req.params.id{})); });'
    )
    helper = "export async function getNote(id: string, userId: string) {\n  return %s;\n}\n"
    open_ = helper % "db.select().from(notes).where(eq(notes.id, id))"
    assert found(code.replace("{}", ""), notes=open_) == ["t02.object-by-request-id"]
    assert found(code.replace("{}", ", req.user.id"), notes=open_) == []


@pytest.mark.parametrize(
    "schema, expected",
    [
        ("createInsertSchema(users)", 1),
        ("createInsertSchema(users).omit({ id: true })", 1),
        ("createInsertSchema(users).omit({ id: true, role: true })", 0),
        ("createInsertSchema(users).pick({ email: true })", 0),
        ("createInsertSchema(users).pick({ role: true })", 1),
        ("base.omit({ role: true })", 0),
    ],
)
def test_drizzle_schemas(schema, expected):
    shared = (
        'export const users = pgTable("users", { id: serial("id"), role: text("role") });\n'
        "export const base = createInsertSchema(users);\n"
        f"export const insertUser = {schema};\n"
    )
    code = (
        'import { insertUser, users } from "./schema";\n'
        'app.post("/users", async (req, res) => {\n'
        "  const data = insertUser.parse(req.body);\n"
        "  await db.insert(users).values({ ...data, active: true });\n});"
    )
    assert len(found(code, schema=shared)) == expected


@pytest.mark.parametrize(
    "text",
    [
        APP + 'app.get("/admin/x", h);\n' * 20_000,
        APP + 'app.use("/x", requireAdmin);\n' * 10_000 + 'app.get("/admin/x", h);\n' * 3_000,
        APP + 'app.get("/admin/x", ' * 10_000,
        APP + "app" + '.get("/x", h)' * 30_000,
        APP + "app.get(" + "a.b(" * 50_000 + ")" * 50_000,
        APP + 'app.get("/x", (req) => {' + "s.f(req.params.id);" * 20_000 + "});",
        APP + 'app.get("/x", (req) => {' + "q(`select from a where id = ${1}`);" * 9_000 + "});",
        APP + "  f(" * 60_000,
        APP + "app.use(app);" * 20_000 + "g(app);" * 20_000,
        APP + "a" * 500_000,
        APP + "a." * 200_000,
        APP + "if (" + "x == " * 50_000 + ") {}",
    ],
)
def test_hostile_files_stay_fast(text):
    started = time.process_time()
    for check in CHECKS:
        check.check(Repo(Path(), {"index.ts": text}))
    assert time.process_time() - started < 10
