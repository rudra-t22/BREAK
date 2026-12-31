"""Where BREAK knows that it can't judge a part of an app, `scan` says so too, not only `doors`."""

import json

import pytest

from breaksec import engine
from breaksec.safety import load_repo

VITE = json.dumps({"dependencies": {"react": "19"}, "devDependencies": {"vite": "7"}})
NEXT = json.dumps({"dependencies": {"next": "15"}})
SUPABASE = json.dumps({"dependencies": {"next": "15", "@supabase/supabase-js": "2"}})
ROUTER = json.dumps({"dependencies": {"react-router": "7"},
                     "devDependencies": {"@react-router/dev": "7"}})  # fmt: skip
PAGE = "export default function Page() {\n  return <p>Hi</p>;\n}\n"
SQL = "create table boats (id uuid);\nalter table boats enable row level security;\n"


def warnings(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    repo = load_repo(tmp_path)
    return engine._start_checks(repo)()[1], engine.scan(repo).warnings


@pytest.mark.parametrize(
    "files, words",
    [
        ({"api/send.js": "module.exports = async (req, res) => res.end();\n"}, "in api/"),
        (
            {"netlify/functions/wipe.ts": "export const handler = async () => wipe();\n"},
            "without a framework",
        ),
        (
            {"worker.ts": "export default { async fetch(request, env) { return wipe(env); } };\n"},
            "without a framework",
        ),
        (
            {"srv.js": 'const http = require("http");\nhttp.createServer(wipe).listen(1);\n'},
            "without a framework",
        ),
        ({"package.json": ROUTER, "app/routes/a.tsx": PAGE}, "React Router's framework"),
        ({".output/server.js": "app.delete('/x', f);\n"}, "did not read these folders"),
        ({"package.json": SUPABASE}, "SQL files with its tables and rules are not here"),
    ],
)
def test_scan_names_what_it_cannot_judge(tmp_path, files, words):
    found = warnings(tmp_path, {"package.json": NEXT, "app/page.tsx": PAGE, **files})[1]
    assert any(words in warning for warning in found)


@pytest.mark.parametrize(
    "files",
    [
        {},
        {"package.json": SUPABASE, "supabase/migrations/1.sql": SQL},
        {"app/api/send/route.ts": "export async function POST() { return send(); }\n"},
        {"dist/server.js": "app.delete('/x', f);\n"},
        {"package.json": VITE, "src/api.ts": "export default { fetch: (id) => get(id) };\n"},
    ],
)
def test_scan_stays_quiet_where_it_can_judge(tmp_path, files):
    found = warnings(tmp_path, {"package.json": NEXT, "app/page.tsx": PAGE, **files})[1]
    assert found == []
