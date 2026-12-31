"""Fastify: register() with a function or import(), and the prefix they get."""

import pytest
from test_more_server_forms import FASTIFY, repo, urls

from breaksec.checks.auth import t01_admin

URL = "/api/admin/users"
ROUTE = '.delete("/users", async (request, reply) => { await db.user.deleteMany(); return {}; });'
HOOK = (
    '.addHook("preHandler", async (req, reply) => { if (req.user?.role !== "admin") '
    "return reply.code(403).send({}); });"
)
OPTIONS = '{ prefix: "/api/admin" }'


def found(files):
    return [f.rule_id for f in t01_admin.check(files)]


@pytest.mark.parametrize(
    "start, name, end",
    [
        ("function (instance, opts, done) {", "instance", "  done();\n}"),
        ("async function (child) {", "child", "}"),
        ("async function admin(instance) {", "instance", "}"),
        ("function (app, opts, done) {", "app", "  done();\n}"),
        ("async (app) => {", "app", "}"),
    ],
)
def test_the_prefix_is_read(start, name, end):
    code = f"{FASTIFY}app.register({start}\n  {name}{ROUTE}\n{end}, {OPTIONS});\n"
    files = repo(code)
    assert urls(files) == [URL]
    assert found(files) == ["breaksec.t01.admin-without-check"]
    assert t01_admin.not_checked(files) == []


def test_a_hook_inside_stays_inside():
    code = (
        f"{FASTIFY}app.register(async (app) => {{\n  app{HOOK}\n  app{ROUTE}\n}}, {OPTIONS});\n"
        f'app.delete("/api/admin/open", async () => {{ await db.user.deleteMany(); }});\n'
    )
    files = repo(code)
    assert urls(files) == ["/api/admin/open", URL]
    assert [f.line for f in t01_admin.check(files)] == [7]


@pytest.mark.parametrize("load", ['import("./plug.js")', 'require("./plug.js")'])
def test_a_plugin_from_another_file(load):
    files = repo(f"{FASTIFY}app.register({load}, {OPTIONS});\n")
    files.files["src/plug.js"] = f"export default async (z) => {{\n  z{ROUTE}\n}};\n"
    assert urls(files) == [URL]
    assert found(files) == ["breaksec.t01.admin-without-check"]


def test_a_plugin_that_nothing_registers_has_no_address():
    files = repo(f"{FASTIFY}app.register(autoload, {{ dir: routes }});\n")
    files.files["src/routes/x.js"] = (
        f"module.exports = async function (fastify) {{ fastify{ROUTE} }};\n"
    )
    assert t01_admin.not_checked(files) != []


def test_a_prefix_inside_the_plugin_is_not_its_own():
    code = (
        f'{FASTIFY}app.register(async (child) => {{\n  const s = {{ prefix: "/cache" }};\n'
        f"  child{ROUTE}\n}});\n"
    )
    assert urls(repo(code)) == ["/users"]


@pytest.mark.parametrize("outer, inner", [("app", "app"), ("fastify", "fastify"), ("a", "b")])
def test_a_register_directly_inside_another_gets_both_prefixes(outer, inner):
    code = (
        f"{FASTIFY}app.register(async ({outer}) => {{\n  {outer}.register(async ({inner}) => {{\n"
        f"    {inner}{ROUTE}\n  }}, {{ prefix: '/people' }});\n}}, {OPTIONS});\n"
    )
    files = repo(code)
    assert urls(files) == ["/api/admin/people/users"]
    assert found(files) == ["breaksec.t01.admin-without-check"]
