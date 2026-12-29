"""Code in a folder called `tests` or `seed` is real code if the app uses it."""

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
        ("school/urls.py", "from school.tests import views", "school/tests/views.py"),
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
        ("src/index.ts", 'import a from "./a.test";', "src/a.test.ts"),
        ("school/conftest.py", "from school.tests import helpers", "school/tests/helpers.py"),
    ],
)
def test_other_test_folders_stay_test_code(path, text, test):
    assert test in code_in({path: text, test: ""})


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
    ],
)
def test_hostile_files_stay_fast(text):
    started = time.perf_counter()
    files = {f"{'a/' * 20}{n}.js": text for n in range(5)} | {"b.py": text, "tests/x.js": ""}
    files_of_tests(Repo(Path(), files))
    assert time.perf_counter() - started < 10
