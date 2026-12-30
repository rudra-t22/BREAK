"""Nothing in an ordinary line may hide a route that stands below it, and every way to a route is
judged."""

import json
import time
from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.checks.auth._routes import MAX_ROUTES, Routes
from breaksec.checks.auth._t01_access import Access
from breaksec.checks.auth._t01_code import parse
from breaksec.doors import javascript
from breaksec.models import Repo

APP = 'import express from "express";\nconst app = express();\n'
PACKAGE = json.dumps({"dependencies": {"express": "5"}})
OPEN = 'app.delete("/api/admin/users/:id", (req, res) => { db.remove(req.params.id); });\n'
PROTECTED = 'app.delete("/api/admin/users/:id", requireAdmin, (req, res) => { db.remove(1); });\n'
LATER = "console.log(`ready on ${3000}`);\n"
NO_CHECK = "breaksec.t01.admin-without-check"


def repo(code, **files):
    files = {name.replace("__", "/") + ".ts": text for name, text in files.items()}
    return Repo(Path(), {"package.json": PACKAGE, "src/server.ts": APP + code, **files})


def found(files):
    return [f.rule_id for f in t01_admin.check(files)]


@pytest.mark.parametrize(
    "line",
    [
        "function clean(t) { return /^```json/.test(t) ? t.slice(7) : t; }",
        "const hasTick = (text) => /`/.test(text);",
        'const a = typeof x === "s" && /`/.test(x);',
        "switch (x) { case /`/.source: break; }",
        "if (x) /`/.test(x);",
        "if (x) {}\n/`/.test(x);",
        "const quoted = a || /`/;",
        "const pattern = a ?? /`/;",
        "const marks = [/[\"'`]/g, /[/`]/];",
        "function no() { throw /`/; }",
        "export default /`/;",
        'const s = `a ${b ? `c` : "`"} d`;',
        'const s = `a ${b.replace(/`/g, "")} d`;',
        'const s = `${ {a: "}"}.a } ${/* ` */ 1}`;',
        "if (a) return'`';",
        'case "a"://  `',
        "const x = total! / 2; const y = `a/`;",
        "const x = (a + b) / 2 + `px/`.length;",
        "const x = i++ / 2 + `a/`.length;",
        "const x = item.return / 2 + `a/`.length;",
        "const x = <span>{done}/{total}</span>;",
        "const x = <Field {...props}\n/>;",
    ],
)
def test_a_line_above_hides_no_route(line):
    assert found(repo(f"{line}\n{OPEN}{LATER}")) == [NO_CHECK]
    assert found(repo(f"{line}\n{PROTECTED}{LATER}")) == []


def test_a_regular_expression_is_blanked_and_a_division_is_not():
    code = "const a = () => /x`y/g; const b = one / two / three;"
    assert parse(code).bare == "const a = () => /   /g; const b = one / two / three;"


@pytest.mark.parametrize(
    "before", [" ", "\t", "/* delete a user */ ", "/** @admin */\t", '"a"; ', "function a() {} "]
)
def test_a_next_handler_that_does_not_start_its_line(before):
    path = "app/api/admin/users/route.ts"
    files = {"package.json": json.dumps({"dependencies": {"next": "15"}})}
    handler = "export async function DELETE(req) { await db.user.deleteMany(); }\n"
    assert found(Repo(Path(), {**files, path: before + handler})) == [NO_CHECK]
    guarded = handler.replace("{ ", "{ await requireAdmin(); ")
    assert found(Repo(Path(), {**files, path: before + guarded})) == []


def test_use_strict_before_use_server():
    assert parse('"use strict";\n"use server";\n').is_server_actions
    assert not parse('"use strict";\nconst a = 1;\n').is_server_actions


def too_many(last):
    harmless = "".join(f'app.get("/p{n}", (req, res) => 1);\n' for n in range(MAX_ROUTES))
    return repo(harmless + last)


def test_too_many_routes_give_a_warning_in_scan_and_doors():
    files = too_many(OPEN)
    (warning,) = t01_admin.not_checked(files)
    assert warning.startswith("ONLY PARTLY CHECKED: 1 route(s) in src/server.ts")
    (note,) = javascript.not_checked(files)
    assert note.startswith("ONLY PARTLY CHECKED: 1 route(s)")


def test_exactly_as_many_routes_as_the_limit_give_no_warning():
    assert t01_admin.not_checked(too_many("")) == []


def test_too_many_routes_of_tanstack_start_give_a_warning():
    start = 'createFileRoute("/api/x")({ server: { handlers: { POST: async () => 1 } } });'
    files = too_many("")
    files.files["src/routes/x.ts"] = start
    assert Routes(Access(files)).not_followed() == {"src/routes/x.ts": 1}


HANDLERS = "const h = () => 1;\nconst check = () => 2;\n"


def chained(count):
    return HANDLERS + "app.get('/a', h)" + ".get('/b', h)" * count + ";"


def checked(count):
    return HANDLERS + 'app.get("/a", ' + "check, " * count + "h);"


@pytest.mark.parametrize("code", [chained(250), checked(60)])
def test_other_limits_give_a_warning_too(code):
    assert t01_admin.not_checked(repo(code))


@pytest.mark.parametrize("code", [chained(20), checked(20)])
def test_below_the_limits_there_is_no_warning(code):
    assert t01_admin.not_checked(repo(code)) == []


ROUTER = (
    'import express from "express";\nexport const router = express.Router();\n'
    'router.delete("/users/:id", (req, res) => { db.remove(req.params.id); });\n'
)
IMPORT = 'import { router } from "./router";\n'


def mounted(*mounts, **files):
    return repo(IMPORT + "".join(mounts), src__router=ROUTER, **files)


GUARDED = 'app.use("/admin", requireAdmin, router);\n'
UNGUARDED = 'app.use("/open/admin", router);\n'


@pytest.mark.parametrize("mounts", [(GUARDED, UNGUARDED), (UNGUARDED, GUARDED)])
def test_an_open_mount_is_judged_and_listed_next_to_a_protected_one(mounts):
    files = mounted(*mounts)
    assert found(files) == [NO_CHECK]
    doors = {door.name: door.opens.name for door in javascript.check(files)}
    assert doors == {
        "DELETE /admin/users/:id": "CERTAIN",
        "DELETE /open/admin/users/:id": "EVERYONE",
    }


def test_two_open_mounts_give_one_finding_and_two_doors():
    files = mounted(UNGUARDED, 'app.use("/other/admin", router);\n')
    assert found(files) == [NO_CHECK]
    assert len(javascript.check(files)) == 2


def test_different_lines_are_not_merged():
    two = OPEN + OPEN.replace("users", "posts")
    assert found(repo(two)) == [NO_CHECK, NO_CHECK]


def test_protected_mounts_stay_quiet():
    files = mounted(GUARDED, GUARDED.replace('"/admin"', '"/v2/admin"'))
    assert found(files) == [] and t01_admin.not_checked(files) == []


def test_a_test_that_mounts_a_router_is_not_a_way_in():
    test = f'{APP}{IMPORT}app.use("/open/admin", router);\n'
    files = mounted(GUARDED, **{"tests__router.test": test})
    assert found(files) == []


def test_two_functions_with_one_parameter_name_keep_their_own_mounts():
    routes = (
        "export function adminRoutes(router) {\n"
        '  router.delete("/users", (req, res) => { db.clear(); });\n}\n'
        "export function openRoutes(router) {\n"
        '  router.get("/health", (req, res) => { res.send("ok"); });\n}\n'
    )
    code = (
        'import { adminRoutes, openRoutes } from "./routes";\n'
        "const a = express.Router(); const b = express.Router();\n"
        'adminRoutes(a); openRoutes(b);\napp.use("/admin", requireAdmin, a);\napp.use("/", b);\n'
    )
    files = repo(code, src__routes=routes)
    urls = sorted(route.url for route in Routes(Access(files)).all)
    assert urls == ["/admin/users", "/health"]
    assert found(files) == []


def test_more_mounts_than_are_followed_give_a_warning():
    files = mounted(*(f'app.use("/m{n}", requireAdmin, router);\n' for n in range(30)))
    assert t01_admin.not_checked(files)


@pytest.mark.parametrize(
    "unit",
    ["=/[", "(/", ")/ ", "'\\", "`", "`${", "`${}", "`${{", "/*", "}\n/x\n", "`${`}", "return "],
)
def test_hostile_text_is_read_in_linear_time(unit):
    text = unit * (400_000 // len(unit))
    started = time.perf_counter()
    parse(text)
    assert time.perf_counter() - started < 10


def test_routers_that_mount_each_other_many_times_stay_fast():
    count = 30
    code = "".join(f"const r{n} = express.Router();\n" for n in range(count))
    for n in range(count - 1):
        code += "".join(f'r{n}.use("/a{m}", r{n + 1});\n' for m in range(20))
    code += f'r{count - 1}.get("/x", h);\n' * 500
    started = time.perf_counter()
    assert len(Routes(Access(repo(code))).all) <= MAX_ROUTES
    assert time.perf_counter() - started < 20


def test_the_same_mount_many_times_stays_fast():
    code = "".join(f"const r{n} = express.Router();\n" for n in range(7))
    code += "app.use(a, b, c);\n" * 200
    for n in range(6):
        code += f'r{n}.use("/a", r{n + 1});\n' * 20
    code += 'r6.get("/x", h);\n' * 3_000
    started = time.perf_counter()
    assert Routes(Access(repo(code))).all
    assert time.perf_counter() - started < 30
