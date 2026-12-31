"""app.use() with a function that answers: a route by another name."""

import pytest
from test_more_server_forms import EXPRESS, repo

from breaksec.checks.auth import t01_admin

APP = f"{EXPRESS}const app = express();\n"
WIPE = "async function wipeAll(req, res) { await db.user.deleteMany(); res.json({}); }\n"
DISPATCH = (
    'async (req, res, next) => {\n  if (req.method === "DELETE") { await db.user.deleteMany(); '
    "return res.json({}); }\n  next();\n}"
)


@pytest.mark.parametrize(
    "code",
    [
        f'{WIPE}app.use("/api/admin/wipe", wipeAll);\n',
        f'app.use("/api/admin/wipe", wipeAll);\n{WIPE}',
        "const wipeAll = async (req, res) => { await db.user.deleteMany(); res.json({}); };\n"
        'app.use("/api/admin/wipe", wipeAll);\n',
        f'{WIPE}app.use("/api/admin/wipe", asyncHandler(wipeAll));\n',
        f'app.use("/api/admin", {DISPATCH});\n',
        f"app.use({DISPATCH});\n",
        f'const admin = {DISPATCH};\napp.use("/api/admin", admin);\n',
    ],
)
def test_it_is_said(code):
    assert t01_admin.not_checked(repo(APP + code)) != []


def test_an_imported_one_is_said():
    code = 'const { wipeAll } = require("./w");\napp.use("/api/admin/wipe", wipeAll);\n'
    files = repo(APP + code)
    files.files["src/w.js"] = (
        "exports.wipeAll = async (req, res) => { await db.user.deleteMany(); res.json({}); };\n"
    )
    assert t01_admin.not_checked(files) != []


@pytest.mark.parametrize(
    "code",
    [
        'app.use("/api", rateLimit({ max: 5 }));\nconst limiter = rateLimit({ max: 5 });\n'
        'app.use("/api", limiter);\n',
        'app.use("/api", cors());\napp.use("/files", express.static("up"));\n'
        'app.use("/api", express.json());\napp.use("/api", morgan("dev"));\n',
        'app.use("/docs", swaggerUi.serve, swaggerUi.setup(spec));\n',
        "function log(req, res, next) { console.log(req.method, req.url); next(); }\n"
        'app.use("/api", log);\n',
        "const guard = (req, res, next) => { if (!req.user) return res.status(401).end(); "
        'next(); };\napp.use("/api/admin", guard);\n',
        "const limit = (req, res, next) => { hits.delete(old); if (hits.has(req.ip)) "
        'return res.status(429).end(); next(); };\napp.use("/api", limit);\n',
        'const audit = async (req, res, next) => { if (req.method !== "GET") '
        'await db.log.create({}); next(); };\napp.use("/api", audit);\n',
        "function failed(err, req, res, next) { res.status(500).json({}); }\n"
        'app.use("/api", failed);\n',
        'function missing(req, res) { res.status(404).json({}); }\napp.use("/api", missing);\n',
        'const spa = (req, res) => res.sendFile(index);\napp.use("/app", spa);\n',
        'app.use("/api/users", require("./users"));\n',
        'app.use("/api", passport.authenticate("jwt"), requireRole("admin"));\n',
    ],
)
def test_ordinary_middleware_stays_quiet(code):
    files = repo(APP + code)
    files.files["src/users.js"] = (
        'const router = require("express").Router();\nmodule.exports = router;\n'
    )
    assert t01_admin.not_checked(files) == []


@pytest.mark.parametrize(
    "call",
    ['app.use("/admin")', 'app.register("/x")', "app.use()", 'app.route("/x")', "app.route({})"]
    + ["app.get()", 'app.get("/x")', "app.all([])", "app.use([])", 'app.on("GET", "/x")']
    + ['app.use("/x", )', 'app.register("/x", {})', "app.use(,)", 'app.basePath("/x")'],
)
def test_an_unfinished_call_stops_no_check(call):
    for tail in ("", ".get()", '.delete("/y")', ".use()", ".route()"):
        t01_admin.not_checked(repo(f"{EXPRESS}const app = express();\n{call}{tail};\n"))
