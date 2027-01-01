"""The checks about access need at most two seconds for a hostile file of 200 KB (ninth review)."""

import time
from pathlib import Path

import pytest

from breaksec.checks import closed_doors
from breaksec.checks.auth import t01_admin, t02_object_owner, t08_self_assigned_role
from breaksec.models import Repo

SIZE = 200_000
PAGE = "export default async function Page() {\n  return <p>{await payouts()}</p>;\n}\n"
SIGN_UP = "supabase.auth.signUp({ options: { data: { role } } });\n"
START = "create function public.n() returns trigger as $$ begin "
END = """ end $$ language plpgsql;
create trigger t after insert on auth.users for each row execute function public.n();
"""
CASE = "case when new.raw_user_meta_data ->> 'role' = 'a' then 'a' else 'b' end;"
ROUTE = 'app.post("/admin/a", (req, res) => { work(); res.json(1); });\n'
COPY = 'await db.update(members).set(c.req.valid("json")).where(1);\n'


def many(text: str) -> str:
    return text * (SIZE // len(text))


def half(text: str) -> str:
    return many(text)[: SIZE // 2]


SQL = "supabase/migrations/1.sql"
HOSTILE = {
    "ifs in a middleware": {
        "app/admin/page.tsx": PAGE,
        "middleware.ts": "export default (req) => {\n"
        + many("if (p.startsWith('/a')) return x(403);\n")
        + "}\n",
    },
    "refusals in a middleware": {
        "app/admin/page.tsx": PAGE,
        "middleware.ts": "export default auth((req) => {\n  if (me.role === 'admin') return 1;\n"
        + many("if (p.startsWith('/api')) return aaaa ")
        + "});\n",
    },
    "roles in SQL": {
        "src/Join.tsx": SIGN_UP,
        SQL: START + many("w text := new.raw_user_meta_data ->> 'role';\n") + END,
    },
    "cases in SQL": {
        "src/Join.tsx": SIGN_UP,
        SQL: START + many("case when then else ") + CASE + END,
    },
    "many sign-ups": {
        "src/Join.tsx": "function J() {\n" + many(SIGN_UP) + "}",
        SQL: START + CASE + END,
    },
    "a schema for many writes": {
        "s.ts": 'const app = new Hono();\napp.patch("/me", zValidator("json", I), async (c) => {\n'
        + many(COPY)
        + "});\n"
    },
    "one helper for many routes": {
        "server.js": "const app = express();\nfunction work() {"
        + half("x();")
        + "}\n"
        + half(ROUTE)
    },
    "one helper for many actions": {
        "app/admin/actions.ts": '"use server";\nfunction work() {'
        + half("x();")
        + "}\n"
        + "".join(f"export async function a{n}() {{ work(); }}\n" for n in range(2_000))
    },
    "a long name with role": {
        "app.py": "from flask import Flask\napp = Flask(__name__)\n\n@app.get('/admin/x/<int:n>')\n"
        "def a(n):\n    " + many("role") + " = 1\n    return db.get(T, n)\n"
    },
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_code_is_quick(name):
    repo = Repo(Path(), {"package.json": '{"dependencies": {"express": "5"}}', **HOSTILE[name]})
    checks = [t01_admin, t02_object_owner, t08_self_assigned_role]
    for check in checks + ([closed_doors] if "app.py" in repo.files else []):
        start = time.process_time()
        check.check(repo)
        assert time.process_time() - start < 2, check.__name__
