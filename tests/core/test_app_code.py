"""Code in a folder called `tests` or `seed` is real code if the app uses it."""

import json
import time
from pathlib import Path

import pytest

from breaksec import engine
from breaksec.app_code import test_files as files_of_tests
from breaksec.models import Repo

ADMIN = "export default (app) => app.post('/admin/x', (req, res) => {});\n"


def code_in(files):
    return set(files_of_tests(Repo(Path(), files)))


@pytest.mark.parametrize(
    ("path", "text", "used"),
    [
        ("server/index.js", 'import tests from "./tests";', "server/tests/index.js"),
        ("server/index.js", 'app.use(require("./tests/router"));', "server/tests/router.js"),
        ("src/server.ts", 'const seed = await import("./seed/index.js");', "src/seed/index.ts"),
        ("src/a/server.ts", 'import {\n  a,\n} from "@/tests/a";', "src/tests/a.ts"),
        ("src/App.vue", '<script>import a from "./tests/a"</script>', "src/tests/a.js"),
        ("src/index.ts", 'import a from "./a.test";', "src/a.test.ts"),
        ("server/index.ts", 'import "./admin.test.js";', "server/admin.test.ts"),
        ("server/index.ts", '/* routes */ import a from "./tests/a";', "server/tests/a.ts"),
        ("server/index.ts", 'await import(/* x */ "./tests/a");', "server/tests/a.ts"),
        ("server/index.ts", "await import(`./tests/a`);", "server/tests/a.ts"),
        ("server/index.ts", 'new Worker("./tests/a.js");', "server/tests/a.js"),
        ("server/index.ts", 'import a from "./tests/routes";', "server/tests/routes.ts"),
        ("bin/server.js", 'require("../server/tests/admin");', "server/tests/admin.js"),
        ("index.html", '<script type="module" src="/tests/main.ts">', "tests/main.ts"),
        ("index.html", "<script src=tests/main.js?v=2></script>", "tests/main.js"),
        ("school/urls.py", "from school.tests import views", "school/tests/views.py"),
        ("school/urls.py", "from school.tests import (\n  a,\n  views)", "school/tests/views.py"),
        ("school/urls.py", "import os, school.tests.views as v", "school/tests/views.py"),
        ("run.py", 'uvicorn.run("tests.main:app")', "tests/main.py"),
        ("school/urls.py", "from .tests.views import show", "school/tests/views.py"),
        ("school/urls.py", 'path("t/", include("school.tests.urls"))', "school/tests/urls.py"),
    ],
)
def test_code_that_the_app_imports_is_no_test_code(path, text, used):
    assert code_in({path: "", used: ""}) == {used}
    assert code_in({path: text, used: ""}) == set()


@pytest.mark.parametrize(
    ("path", "text", "test"),
    [
        ("server/index.js", '// import tests from "./tests";', "server/tests/index.js"),
        ("server/index.js", 'import a from "./contests";', "server/tests/index.js"),
        ("server/a.test.js", 'import tests from "./tests/help";', "server/tests/help.js"),
        ("vitest.config.ts", 'import setup from "./tests/setup";', "tests/setup.ts"),
        ("prisma/seed.ts", 'import users from "./seeds/users";', "prisma/seeds/users.ts"),
        ("scripts/reset.ts", 'import users from "../seeds/users";', "seeds/users.ts"),
        ("school/conftest.py", "from school.tests import helpers", "school/tests/helpers.py"),
    ],
)
def test_other_test_folders_stay_test_code(path, text, test):
    assert test in code_in({path: text, test: ""})


@pytest.mark.parametrize(
    ("path", "package"),
    [
        ("pages/api/admin.test.ts", {"dependencies": {"next": "16"}}),
        ("src/pages/api/__tests__/admin.ts", {"dependencies": {"next": "16"}}),
        ("app/__tests__/page.tsx", {"dependencies": {"next": "16"}}),
        ("app/routes/admin.test.tsx", {"dependencies": {"@remix-run/react": "2"}}),
        ("api/admin.test.ts", {"dependencies": {"vite": "8"}}),
        ("pages/api/admin.test.ts", None),
        ("pages/api/admin.test.ts", []),
        ("tests/server.js", {"main": "tests/server.js"}),
        ("tests/server.js", {"main": "./tests/server"}),
        ("tests/index.js", {"exports": {".": {"import": "./tests"}}}),
        ("tests/server.js", {"bin": {"app": "tests/server.js"}}),
        ("tests/server.js", {"scripts": {"start": "PORT=1 node ./tests/server.js"}}),
        ("tests/server.ts", {"scripts": {"start": "tsc && node dist/tests/server.js"}}),
        ("src/tests/server.ts", {"scripts": {"start": "node dist/tests/server.js"}}),
    ],
)
def test_code_that_a_framework_or_package_json_starts_is_no_test_code(path, package):
    files = {path: ""}
    if package is not None:
        files["package.json"] = json.dumps(package)
    assert code_in(files) == set()


@pytest.mark.parametrize(
    ("path", "package"),
    [
        ("src/pages/Home.test.tsx", {"dependencies": {"vite": "8", "react": "19"}}),
        ("e2e/pages/login.spec.ts", {"dependencies": {"next": "16"}}),
        ("server/routes/users.test.js", {"dependencies": {"express": "5"}}),
        ("tests/run.js", {"scripts": {"test": "node tests/run.js"}}),
        ("tests/a.test.ts", {"scripts": {"check": "npx vitest tests/a.test.ts"}}),
        ("seeds/index.ts", {"scripts": {"db:seed": "tsx seeds/index.ts"}}),
        ("tests/server.js", {"scripts": [1], "main": 3, "bin": None}),
    ],
)
def test_ordinary_tests_stay_test_code(path, package):
    assert code_in({path: "", "package.json": json.dumps(package)}) == {path}


def test_a_script_that_package_json_starts_is_read_too():
    files = {"scripts/run.js": 'require("../tests/server");', "tests/server.js": ""}
    assert code_in(files) == {"tests/server.js"}
    files["package.json"] = json.dumps({"scripts": {"start": "node scripts/run.js"}})
    assert code_in(files) == set()


def test_an_open_admin_address_with_the_name_of_a_test_is_reported():
    code = "export default async (req, res) => { await db.user.deleteMany(); res.json({}); };\n"
    found = engine.scan(Repo(Path(), {"pages/api/admin/users.test.ts": code}))
    assert found.findings and found.test_files == 0


def test_real_code_can_import_more_real_code():
    files = {
        "server/index.js": 'import tests from "./tests/index.js";',
        "server/tests/index.js": 'import { save } from "./save";',
        "server/tests/save.js": "",
        "server/tests/save.spec.js": 'import { save } from "./save";',
        "server/tests/helpers.js": "",
    }
    assert code_in(files) == {"server/tests/save.spec.js", "server/tests/helpers.js"}


def test_an_open_admin_route_in_a_used_tests_folder_is_reported():
    files = {
        "server/index.js": 'import express from "express";\nimport tests from "./tests";\n'
        "const app = express();\ntests(app);\n",
        "server/tests/index.js": ADMIN,
    }
    found = engine.scan(Repo(Path(), files))
    assert [f.path for f in found.findings] == ["server/tests/index.js"]
    assert found.test_files == 0
    files["server/index.js"] = "const app = express();\n"
    found = engine.scan(Repo(Path(), files))
    assert found.findings == [] and found.test_files == 1


@pytest.mark.parametrize(
    "text",
    [
        "".join(f'import "@/tests/{n}";' for n in range(60_000)),
        'import "./tests/x";' * 50_000,
        "import " * 140_000,
        "from " + " " * 900_000,
        "from x import (" * 60_000,
        "import " + "a.tests," * 100_000,
        "'" * 900_000,
        "".join(f"'tests/{n}'" for n in range(60_000)),
        "/* " * 200 + "'./tests/x" * 80_000,
    ],
)
def test_hostile_files_stay_fast(text):
    started = time.perf_counter()
    files = {f"{'a/' * 20}{n}.js": text for n in range(5)} | {"b.py": text, "tests/x.js": ""}
    files_of_tests(Repo(Path(), files))
    assert time.perf_counter() - started < 10


@pytest.mark.parametrize(
    "package",
    [
        '{"main": ' + "[" * 400_000,
        '{"main": ' + "[" * 900 + "]" * 900 + "}",
        json.dumps({"scripts": {str(n): "node tests/" + "a " * 20 for n in range(12_000)}}),
        json.dumps({"scripts": {"a": "npx " * 200_000}}),
        json.dumps({"scripts": {"start": "a=" * 400_000}}),
    ],
)
def test_a_hostile_package_file_stays_fast(package):
    started = time.perf_counter()
    files_of_tests(Repo(Path(), {"package.json": package, "tests/x.js": ""}))
    assert time.perf_counter() - started < 5
