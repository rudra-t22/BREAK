"""A route that BREAK can't follow gives a warning, so that "nothing found" never hides it."""

import json
import time
import tracemalloc
from pathlib import Path

import pytest

from breaksec import engine
from breaksec.checks.auth._routes import Routes
from breaksec.checks.auth._t01_access import Access
from breaksec.checks.auth.t01_admin import check, not_checked
from breaksec.models import Repo

APP = 'import express from "express";\nconst app = express();\n'
PACKAGE = json.dumps({"dependencies": {"express": "5", "inngest": "3", "@clerk/express": "1"}})
OPEN = "(req, res) => { res.json(db.all()); }"
LIST = f"export const list = {OPEN};\n"


def repo(code, **files):
    files = {name.replace("__", "/") + ".ts": text for name, text in files.items()}
    return Repo(Path(), {"package.json": PACKAGE, "src/server.ts": APP + code, **files})


@pytest.mark.parametrize(
    ("code", "files"),
    [
        (f'const API = "/api";\napp.get(`${{API}}/admin/users`, {OPEN});', {}),
        (f'const API = "/api/admin";\napp.get(API + "/users", {OPEN});', {}),
        (f"app.get(`${{config.base}}/admin/users`, {OPEN});", {}),
        (f"app.get(/^\\/admin\\/users/, {OPEN});", {}),
        (
            f'import {{ PATHS }} from "./paths";\napp.get(PATHS.users, {OPEN});',
            {"src__paths": 'export const PATHS = {\n  users: "/admin/users",\n};\n'},
        ),
        (
            'import { list } from "@controllers/admin";\napp.get("/admin/users", list);',
            {"src__controllers__admin": LIST},
        ),
        (
            'import { list } from "./controllers";\napp.get("/admin/users", list);',
            {
                "src__controllers__index": 'export * from "./admin";',
                "src__controllers__admin": LIST,
            },
        ),
        (
            'import { admin } from "./controllers";\napp.get("/admin/users", admin.list);',
            {
                "src__controllers__index": 'export { default as admin } from "./admin";',
                "src__controllers__admin": f"const list = {OPEN};\nexport default {{ list }};\n",
            },
        ),
        (
            'app.get("/admin/users", require("./admin").list);',
            {"src__admin": f"exports.list = {OPEN};\n"},
        ),
    ],
)
def test_these_routes_are_followed(code, files):
    found = check(repo(code, **files))
    assert [f.rule_id for f in found] == ["breaksec.t01.admin-without-check"]
    assert not_checked(repo(code, **files)) == []


@pytest.mark.parametrize(
    "code",
    [
        f"app.get(settings.path, {OPEN});",
        'import { list } from "@controllers/admin";\napp.get("/users", list);',
        'import { list } from "./missing";\napp.get("/users", requireLogin, list);',
        'app.get("/users/:id", controllers.show);',
        "app[route.method](route.path, route.handler);",
        'import adminRouter from "./missing";\napp.use("/admin", adminRouter);',
        'import { serve } from "inngest";\napp.get("/admin/jobs", serve({}));',
    ],
)
def test_these_routes_give_a_warning(code):
    (warning,) = not_checked(repo(code))
    assert warning.startswith("ONLY PARTLY CHECKED: 1 route(s) in src/server.ts")


@pytest.mark.parametrize(
    "code",
    [
        f'app.get("/users", {OPEN});\napp.use(express.json());\napp.get("env");',
        'import { serve } from "inngest";\napp.all("/api/inngest", serve({ client }));',
        'import { clerkMiddleware } from "@clerk/express";\napp.use("/api", clerkMiddleware());',
        f'app.get(/^(?!\\/api).*/, {OPEN});\napp.get("*", {OPEN});',
        'import { list } from "./missing";\napp.get("/admin/users", requireAdmin, list);',
        'const limiter = rateLimit({ max: 5 });\napp.use("/api", limiter);',
        'cache.get(key, fallback);\ncache[name]("/x");',
        '// app.get(path, handler);\nconst text = "app.get(path, handler)";',
    ],
)
def test_ordinary_code_gives_no_warning(code):
    assert not_checked(repo(code)) == []


def test_a_variable_called_app_in_another_kind_of_program_gives_no_warning():
    code = "export function start(app) {\n  app.get(Service, other);\n}\n"
    assert not_checked(Repo(Path(), {"src/main.ts": code})) == []
    assert not_checked(Repo(Path(), {"package.json": PACKAGE, "tests/a.ts": code})) == []


def test_the_warning_makes_the_scan_incomplete():
    result = engine.scan(repo('app.get("/users", controllers.list);'))
    assert result.findings == [] and "ONLY PARTLY CHECKED: 1 route(s)" in result.warnings[0]


@pytest.mark.parametrize(
    "text",
    [
        "".join(f"app.get(`${{A{n}}}/x`, b{n});\n" for n in range(20_000)),
        "app[a](b);" * 50_000,
        "app.get(" + "a + " * 100_000 + "b, c);",
        "".join(f'const A{n} = "/x";\n' for n in range(30_000)) + "app.get(A1, b);" * 9_000,
        'export * from "./server";\n' * 20_000 + 'app.get("/x", a.b);\n' * 3_000,
        "".join(f'import a{n} from "@x/{n}";app.get("/x", a{n});\n' for n in range(9_000)),
    ],
)
def test_hostile_files_stay_fast(text):
    started = time.perf_counter()
    not_checked(repo(text))
    assert time.perf_counter() - started < 10


def test_nested_middleware_lists_stay_small_in_memory():
    many = "[" + ", ".join(["[" + ", ".join(["a"] * 49) + "]"] * 8) + "]"
    text = f'app.use("/", {many});\n' * 100 + 'app.get("/x", (req, res) => {});\n' * 1_000
    tracemalloc.start()
    try:
        files = repo(text)
        routes = Routes(Access(files))
        assert tracemalloc.get_traced_memory()[1] < 100_000_000
    finally:
        tracemalloc.stop()
    assert len(routes.all) == 1_000
    assert not_checked(files)  # we did not look at all of the middleware


def test_a_guard_after_a_few_others_still_counts():
    text = "app.use(cors());\n" * 50 + 'app.get("/admin/x", requireAdmin, (req, res) => {});'
    assert not check(repo(text)) and not not_checked(repo(text))
