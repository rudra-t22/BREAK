"""get() and post() in code that a browser loads are not routes of the server."""

import pytest
from test_more_server_forms import EXPRESS, repo

from breaksec.checks.auth import t01_admin

SERVER = f'{EXPRESS}const app = express();\napp.get("/health", (req, res) => res.send("ok"));\n'
JQUERY = (
    '$(function () {\n  $.get("/api/users", function (data) { render(data); });\n'
    '  jQuery.post("/api/users", { a: 1 }, function () { alert("ok"); });\n});\n'
)
WRAPPER = 'export const load = (cb) => api.get("/users", (r) => cb(r));\n'


@pytest.mark.parametrize(
    "path, code",
    [
        ("public/js/app.js", JQUERY),
        ("src/widgets.js", JQUERY),
        ("public/app.js", 'api.delete("/users", () => {});\n'),
        ("static/app.js", WRAPPER),
        ("client/src/x.js", WRAPPER),
    ],
)
def test_browser_code_is_quiet(path, code):
    files = repo(SERVER)
    files.files[path] = code
    assert t01_admin.not_checked(files) == []


@pytest.mark.parametrize("path", ["client/routes.js", "public/server.js", "src/routes.js"])
def test_a_server_there_is_still_said(path):
    files = repo(SERVER)
    files.files["package.json"] = '{"dependencies": {"express": "5"}}'  # no Fastify plugins
    files.files[path] = (
        'const express = require("express");\n'
        'module.exports = (web) => { web.delete("/users", async (req, res) => {}); };\n'
    )
    assert t01_admin.not_checked(files) != []
