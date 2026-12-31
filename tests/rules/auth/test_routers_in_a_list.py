"""Routers mounted in a loop over a list: read the common form, else say "not followed"."""

import pytest
from test_more_server_forms import EXPRESS, RUN, repo, urls

from breaksec.checks.auth import t01_admin
from breaksec.doors import javascript

ADMIN = (
    f'{EXPRESS}const router = Router();\nrouter.delete("/users", {RUN});\nexport default router;\n'
)
AUTH = (
    f"{EXPRESS}const router = Router();\n"
    'router.post("/login", (req, res) => res.send(1));\nexport default router;\n'
)
APP = (
    f'{EXPRESS}import index from "./routes";\nconst app = express();\napp.use("/v1", index);\n'
    "app.listen(3000);\n"
)
TOP = (
    f'{EXPRESS}import adminRoute from "./admin.route";\nimport authRoute from "./auth.route";\n'
    "const router = Router();\n"
)
LIST = (
    'const defaultRoutes = [\n  { path: "/auth", route: authRoute },\n'
    '  { path: "/admin", route: adminRoute },\n];\n'
)


def app_of(index):
    return repo(
        APP,
        **{
            "src__routes": f"{TOP}{index}export default router;\n",
            "src__admin.route": ADMIN,
            "src__auth.route": AUTH,
        },
    )


@pytest.mark.parametrize(
    "loop",
    [
        "defaultRoutes.forEach((route) => {\n  router.use(route.path, route.route);\n});\n",
        "defaultRoutes.forEach(route => router.use(route.path, route.route));\n",
        "defaultRoutes.forEach(({ path, route }) => router.use(path, route));\n",
        "for (const r of defaultRoutes) {\n  router.use(r.path, r.route);\n}\n",
        "for (const { path, route } of defaultRoutes) router.use(path, route);\n",
    ],
)
def test_a_list_of_routers_is_read(loop):
    found = app_of(LIST + loop)
    assert urls(found) == ["/v1/admin/users", "/v1/auth/login"]
    assert t01_admin.not_checked(found) == []
    assert [f.rule_id for f in t01_admin.check(found)] == ["breaksec.t01.admin-without-check"]


@pytest.mark.parametrize(
    "mounting",
    [
        "readFromSomewhere().forEach((r) => router.use(r.path, r.route));\n",
        "for (const r of makeList()) router.use(r.path, r.route);\n",
        "function mount(path, child) {\n  router.use(path, child);\n}\n"
        'mount("/admin", adminRoute);\n',
        'router.use("/admin", (await import("./admin.route")).default);\n',
    ],
)
def test_a_mount_that_cannot_be_followed_is_said(mounting):
    assert t01_admin.not_checked(app_of(mounting)) != []


def test_a_router_that_nothing_mounts_has_no_address():
    found = repo(APP.replace("index", "nothing"), **{"src__admin.route": ADMIN})
    assert t01_admin.not_checked(found) != []


OK = "(req, res) => res.send(1)"


@pytest.mark.parametrize(
    "code",
    [
        f'const router = Router();\nrouter.get("/a", {OK});\n'
        "const app = express();\napp.use(router);\n",
        f'const app = express();\napp.get("/a", {OK});\n',
        "const app = express();\napp.use(cors(), helmet());\napp.use(express.json());\n"
        f'app.get("/a", {OK});\n',
        f'const app = express();\nfor (const m of list) app.use(m);\napp.get("/a", {OK});\n',
    ],
)
def test_ordinary_mounts_stay_quiet(code):
    assert t01_admin.not_checked(repo(EXPRESS + code)) == []


def test_a_router_that_nothing_mounts_stays_in_the_list_of_doors():
    found = repo(APP.replace("index", "nothing"), **{"src__admin.route": ADMIN})
    assert [door.name for door in javascript.check(found)] == ["DELETE /users"]
    assert javascript.not_checked(found) != []


@pytest.mark.parametrize("path", ['"/admin"', "'/admin'"])
def test_a_list_with_one_entry(path):
    loop = (
        f"const only = [\n  {{ path: {path}, route: adminRoute }},\n];\n"
        "only.forEach((route) => {\n  router.use(route.path, route.route);\n});\n"
    )
    found = app_of(loop)
    assert "/v1/admin/users" in urls(found)
    assert [f.rule_id for f in t01_admin.check(found)] == ["breaksec.t01.admin-without-check"]
