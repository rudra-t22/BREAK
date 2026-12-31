"""A call that looks like a route, on something that BREAK doesn't know, is not passed over."""

import json
import time
from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin
from breaksec.models import Repo

PACKAGE = json.dumps({"dependencies": {"express": "5", "hono": "4", "fastify": "5",
                                       "axios": "1", "msw": "2", "supertest": "7"}})  # fmt: skip
APP = 'import express from "express";\nconst app = express();\n'
RUN = "async (req, res) => { await db.user.deleteMany(); res.json({}); }"


def repo(code, **files):
    files = {name.replace("__", "/") + ".ts": text for name, text in files.items()}
    return Repo(Path(), {"package.json": PACKAGE, "src/server.ts": APP + code, **files})


def warned(files):
    return t01_admin.not_checked(files)


@pytest.mark.parametrize(
    "line",
    [
        f'srv.delete("/api/admin/users", {RUN});',
        f'srv?.delete("/api/admin/users", {RUN});',
        f'srv.put /* all */ ("/api/admin/users", {RUN});',
        f"srv.post<{{ a: 1 }}, Body<Record<string, (a: number) => void>>>('/x', {RUN});",
        'import { wipe } from "./wipe";\nsrv.delete("/api/admin/users", requireLogin, wipe);',
        'function wipe(req, res) { db.clear(); }\nsrv.delete("/x", wipe);',
        f'srv.on("DELETE", "/api/admin/users", {RUN});',
        f'srv.on(["PUT", "DELETE"], "/api/admin/users", {RUN});',
        "app.openapi(wipeRoute, async (c) => { await db.user.deleteMany(); });",
        "srv.route({ method: 'DELETE', url: '/x', handler: async () => db.clear() });",
        f'srv.route("/api/admin/users").delete({RUN});',
        f'app.use("/api/admin/wipe", {RUN});',
        f'srv.use("/api/admin/wipe", {RUN});',
    ],
)
def test_a_route_on_something_unknown_gives_a_warning(line):
    wipe = "export async function wipe(req, res) { await db.user.deleteMany(); }\n"
    (warning,) = warned(repo(line + "\n", src__wipe=wipe))
    assert warning.startswith("ONLY PARTLY CHECKED: 1 route(s) in src/server.ts")


@pytest.mark.parametrize(
    "code",
    [
        'await api.get("/users");\nawait api.post("/users", { name });',
        'const body = { a: 1 };\nawait api.post("/users", body);',
        'import axios from "axios";\naxios.get("/x", { onDownloadProgress: (e) => e });',
        'import { http } from "msw";\nhttp.get("/api/users", () => HttpResponse.json([]));',
        'await request(app).get("/x").expect(200);\nawait agent.delete("/x").expect((r) => r);',
        'cache.get("/users", async () => load());\nconst found = map.get("/x");',
        'await apiClient.get("/users", () => refresh());',
        "await request.post('/x', { data: { a: 1 } });",
        "const a = headers.get('/x') ?? params.get('id', fallback);",
        'app.use("/static", express.static("public"));\napp.use((req, res) => res.end());',
        'app.use("/api", (req, res, next) => { log(req); next(); });',
        'app.use("*", (req, res) => res.status(404).send("Not found"));',
        'app.get("env");',
        f'const text = `srv.delete("/x", {RUN})`; // srv.delete("/y", (a) => a)',
    ],
)
def test_clients_and_ordinary_lines_stay_quiet(code):
    assert warned(repo(code + "\n")) == []


def test_tests_browser_code_and_other_apps_stay_quiet():
    line = f'srv.delete("/x", {RUN});\n'
    assert warned(repo("", tests__a_test=line)) == []
    assert warned(Repo(Path(), {"src/a.ts": line})) == []  # no server framework here
    vite = json.dumps({"devDependencies": {"vite": "7"}})
    files = {"package.json": PACKAGE, "web/package.json": vite, "web/src/nav.ts": line}
    assert warned(Repo(Path(), files)) == []
    assert warned(repo("", src__page='"use client";\n' + line)) == []


@pytest.mark.parametrize(
    "unit",
    [
        'x.get("/a", ',
        "x.get(",
        ".get<",
        "x.route('/a')",
        'x.on("GET", "/a", h);',
        'x.get("/a", h);',
    ],
)
def test_hostile_files_stay_fast(unit):
    text = unit * (300_000 // len(unit))
    started = time.perf_counter()
    warned(repo(text))
    assert time.perf_counter() - started < 20
