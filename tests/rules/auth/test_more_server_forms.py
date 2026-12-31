"""Ordinary ways to create an app or a router: their routes are read, not only warned about."""

import json
from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.checks.auth._routes import Routes
from breaksec.checks.auth._t01_access import Access
from breaksec.models import Repo

PACKAGE = json.dumps({"dependencies": {"express": "5", "hono": "4", "fastify": "5"}})
EXPRESS = 'import express, { Router } from "express";\n'
HONO = 'import { Hono } from "hono";\n'
FASTIFY = 'import Fastify from "fastify";\nconst app = Fastify();\n'
RUN = "async (req, res) => { await db.user.deleteMany(); res.send({}); }"
URL = "/api/admin/users"


def repo(code, **files):
    files = {name.replace("__", "/") + ".ts": text for name, text in files.items()}
    return Repo(Path(), {"package.json": PACKAGE, "src/server.ts": code, **files})


def urls(files):
    return sorted(route.url for route in Routes(Access(files)).all)


def read(files, address=URL):
    assert urls(files) == [address]
    assert t01_admin.not_checked(files) == []
    assert [f.rule_id for f in t01_admin.check(files)] == ["breaksec.t01.admin-without-check"]


@pytest.mark.parametrize(
    "code",
    [
        f"{EXPRESS}class Server {{\n  private app = express();\n"
        f'  routes() {{\n    this.app.delete("{URL}", {RUN});\n  }}\n}}\n',
        f'{EXPRESS}class Server {{\n  readonly app = express()\n\n  go() {{ this.app.delete("{URL}", {RUN}); }}\n}}\n',  # noqa: E501
        f'{EXPRESS}let app;\napp = express();\napp.delete("{URL}", {RUN});\n',
        f'const express = require("express"), app = express();\napp.delete("{URL}", {RUN});\n',
        f'{EXPRESS}const app = express(), admin = express.Router();\nadmin.delete("/users", {RUN});\napp.use("/api/admin", admin);\n',  # noqa: E501
        f'{EXPRESS}const app = module.exports = express();\napp.delete("{URL}", {RUN});\n',
        f'{EXPRESS}const app = express();\nconst api = app;\napi.delete("{URL}", {RUN});\n',
        f'{HONO}export default new Hono().get("/health", (c) => c.text("ok")).delete("{URL}", {RUN});\n',  # noqa: E501
        f'{HONO}function createApp() {{\n  return new Hono();\n}}\nconst app = createApp();\napp.delete("{URL}", {RUN});\n',  # noqa: E501
        f'{HONO}const createApp = () => new Hono();\nconst app = createApp();\napp.delete("{URL}", {RUN});\n',  # noqa: E501
        f'{HONO}const app = new Hono<{{\n  Bindings: Env;\n}}>();\napp.delete("{URL}", {RUN});\n',
    ],
)
def test_the_route_is_read(code):
    files = repo(code)
    if "/health" in code:
        assert urls(files) == [URL, "/health"]
        assert [f.line for f in t01_admin.check(files)] == [2]
    else:
        read(files)


def test_a_router_in_a_class_field_is_read_but_its_address_is_not_known():
    code = (
        f"{EXPRESS}export class Admin {{\n  public router: Router = Router();\n"
        f'  constructor() {{\n    this.router.delete("{URL}", {RUN});\n  }}\n}}\n'
    )
    files = repo(code)
    assert urls(files) == [URL]
    assert [f.rule_id for f in t01_admin.check(files)] == ["breaksec.t01.admin-without-check"]
    assert t01_admin.not_checked(files) != []  # nothing read mounts this router


def test_a_chain_on_a_router_that_is_the_export_of_its_file():
    routes = f'{EXPRESS}module.exports = express.Router().delete("/users", {RUN});\n'
    app = f'{EXPRESS}const app = express();\napp.use("/api/admin", require("./routes"));\n'
    files = repo(app)
    files.files["src/routes.ts"] = routes
    read(files)


def test_a_factory_in_another_file():
    factory = f"{HONO}export function createRouter() {{\n  const r = new Hono();\n  return r;\n}}\n"
    code = (
        'import { createRouter } from "./factory";\nconst app = createRouter();\n'
        f'app.delete("{URL}", {RUN});\n'
    )
    read(repo(code, src__factory=factory))


def test_a_chain_that_is_mounted():
    routes = f'{HONO}export default new Hono().delete("/users", {RUN});\n'
    code = f'{HONO}import admin from "./admin";\nconst app = new Hono();\napp.route("/api/admin", admin);\n'  # noqa: E501
    read(repo(code, src__admin=routes))


def test_guards_of_the_alias_and_of_the_app_are_the_same():
    code = (
        f"{EXPRESS}const app = express();\nconst api = app;\napp.use(requireAdmin);\n"
        f'api.delete("{URL}", {RUN});\n'
    )
    assert t01_admin.check(repo(code)) == []


@pytest.mark.parametrize("name", ["instance", "f"])
@pytest.mark.parametrize(
    "plugin",
    [
        'export default async function plugin({0}, opts) {{\n  {0}.delete("{1}", {2});\n}}\n',
        'module.exports = async ({0}) => {{\n  {0}.delete("{1}", {2});\n}};\n',
    ],
)
def test_a_fastify_plugin_with_any_parameter_name(name, plugin):
    code = FASTIFY + 'app.register(require("./users"), { prefix: "/api/admin" });\n'
    read(repo(code, src__users=plugin.format(name, "/users", RUN)))


def test_a_function_of_a_client_is_not_a_fastify_plugin():
    helper = 'export function load(api) {\n  return api.get("/users");\n}\n'
    files = repo(FASTIFY, src__helper=helper)
    assert urls(files) == [] and t01_admin.not_checked(files) == []


def test_other_assignments_make_no_router():
    code = (
        f"{EXPRESS}const app = express();\noptions.router = Router();\nif (app == express()) {{}}\n"  # noqa: E501
    )
    assert urls(repo(code)) == [] and t01_admin.not_checked(repo(code)) == []
