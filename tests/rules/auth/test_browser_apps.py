"""Vite and TanStack Start apps, written the way Lovable, Bolt and Claude Code write them."""

import json
import time
from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin, t02_object_owner, t08_self_assigned_role
from breaksec.checks.auth._app_kind import Kind, app_of
from breaksec.models import Label, Repo

VITE = json.dumps({"dependencies": {"react": "18"}, "devDependencies": {"vite": "5"}})
START = json.dumps(
    {"dependencies": {"@tanstack/react-start": "1"}, "devDependencies": {"vite": "7"}}
)
NEXT = json.dumps({"dependencies": {"next": "16"}, "devDependencies": {"vite": "5"}})
MIGRATION = "supabase/migrations/20260101000000_init.sql"


def scan(files, package=VITE):
    repo = Repo(Path(), {"package.json": package, **files})
    checks = (t01_admin, t02_object_owner, t08_self_assigned_role)
    return [f for module in checks for f in module.check(repo)]


def found(files, package=VITE):
    return sorted(
        (f.path, f.line, f.rule_id.removeprefix("breaksec.")) for f in scan(files, package)
    )


@pytest.mark.parametrize(
    "path, files, kind",
    [
        ("src/pages/Admin.tsx", {"package.json": VITE}, Kind.BROWSER),
        ("src/api/orders.ts", {"package.json": VITE}, Kind.BROWSER),
        ("supabase/functions/admin/index.ts", {"package.json": VITE}, Kind.OTHER),
        ("server/admin.ts", {"package.json": VITE}, Kind.OTHER),
        ("src/a.ts", {"package.json": NEXT}, Kind.OTHER),
        ("src/a.ts", {"package.json": START}, Kind.START),
        ("src/a.ts", {"package.json": "{}", "vite.config.ts": ""}, Kind.BROWSER),
        ("src/a.ts", {"package.json": "[" * 90_000}, Kind.OTHER),
        ("src/a.ts", {"package.json": "[1]"}, Kind.OTHER),
        ("src/a.ts", {}, Kind.OTHER),
        ("apps/web/src/a.ts", {"package.json": NEXT, "apps/web/package.json": VITE}, Kind.BROWSER),
    ],
)
def test_kind_of_app(path, files, kind):
    assert app_of(Repo(Path(), files), path)[1] is kind


# --- Threat 1, Vite ---

ADMIN = """import { useOrders } from "@/hooks/useOrders";
import { useAdmin } from "@/hooks/useAdmin";

const AdminDashboard = () => {
  const { isAdmin } = useAdmin();
  const { orders, remove } = useOrders();
  if (!isAdmin) return <Navigate to="/" />;
  return <OrderTable orders={orders} onDelete={remove} />;
};

export default AdminDashboard;
"""
HOOKS = {
    "src/hooks/useOrders.ts": """import { supabase } from "@/integrations/supabase/client";
export const useOrders = () => {
  const { data } = useQuery({
    queryFn: async () => await supabase.from("orders").select("*, profiles(email)"),
  });
  const remove = async (id: string) => await supabase.from("orders").delete().eq("id", id);
  return { orders: data, remove };
};
""",
    "src/hooks/useAdmin.ts": """import { supabase } from "@/integrations/supabase/client";
export function useAdmin() {
  useEffect(() => {
    supabase.from("user_roles").select("role").eq("user_id", user.id).maybeSingle();
  }, [user]);
}
""",
}
TABLES = """create table public.orders (id uuid primary key, user_id uuid);
create table public.user_roles (user_id uuid, role text);
alter table public.orders enable row level security;
alter table public.user_roles enable row level security;
"""
ADMINS = "create policy a on public.orders for all to authenticated using ({});\n"


def admin_app(sql, path="src/pages/AdminDashboard.tsx"):
    return {path: ADMIN, **HOOKS, MIGRATION: sql}


@pytest.mark.parametrize(
    "condition, rule",
    [
        ("public.has_role(auth.uid(), 'admin')", None),
        ("is_admin()", None),
        ("(auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'", None),
        (
            "exists (select 1 from user_roles r where r.user_id = auth.uid() and role = 'admin')",
            None,
        ),
        ("auth.uid() = user_id or has_role(auth.uid(), 'admin')", None),
        ("true", "t01.admin-data-open"),
        ("auth.uid() is not null", "t01.admin-data-open"),
        ("(is_admin() or true)", "t01.admin-data-open"),
        # visitors can change their own user_metadata
        ("(auth.jwt() -> 'user_metadata' ->> 'role') = 'admin'", "t01.admin-data-open"),
    ],
)
def test_the_policy_decides_about_an_admin_page(condition, rule):
    expected = [("src/pages/AdminDashboard.tsx", 4, rule)] if rule else []
    assert found(admin_app(TABLES + ADMINS.format(condition))) == expected


def test_no_policy_blocks_everyone_and_no_rls_blocks_nobody():
    assert found(admin_app(TABLES)) == []
    [finding] = scan(admin_app(TABLES.replace("alter table public.orders enable", "-- ")))
    assert finding.label is Label.DETECT_ONLY and '"orders"' in finding.message


def test_open_for_reading_only_is_a_hint():
    sql = TABLES + "create policy r on orders for select using (true);\n"
    [finding] = scan(admin_app(sql))
    assert finding.label is Label.MANUAL_CHECK and "read" in finding.message


def test_without_sql_there_is_one_manual_check():
    files = {"src/pages/AdminDashboard.tsx": ADMIN, "src/pages/admin/Orders.tsx": ADMIN, **HOOKS}
    [finding] = scan(files)
    assert finding.rule_id == "breaksec.t01.admin-policies-not-seen"
    assert finding.label is Label.MANUAL_CHECK and '"orders"' in finding.message


@pytest.mark.parametrize(
    "app",
    [
        'const Panel = lazy(() => import("./pages/Panel"));\nexport default () => (\n'
        '  <Route path="/admin/*" element={<Guard role="admin"><Panel /></Guard>} />\n);',
        'import Panel from "./pages/Panel";\n'
        'const router = createBrowserRouter([{ path: "/admin", element: <Panel /> }]);',
    ],
)
def test_a_page_that_only_the_router_calls_admin(app):
    files = admin_app(TABLES + ADMINS.format("true"), "src/pages/Panel.tsx")
    expected = [("src/pages/Panel.tsx", 4, "t01.admin-data-open")]
    assert found({**files, "src/App.tsx": app}) == expected
    assert found({**files, "src/App.tsx": app.replace("/admin", "/panel")}) == []


@pytest.mark.parametrize(
    "function, reported",
    [
        ("security definer as $$ begin delete from users; end $$", True),
        ("security definer as $$ begin if not is_admin() then raise 'no'; end if; end $$", False),
        ("as $$ begin delete from users; end $$", False),  # runs with the caller's rights
    ],
)
def test_database_functions(function, reported):
    page = 'export default function Admin() {\n  supabase.rpc("wipe");\n}\n'
    sql = f"create function public.wipe() returns void language plpgsql {function};\n"
    assert bool(found({"src/pages/Admin.tsx": page, MIGRATION: sql})) is reported


def test_nextjs_is_judged_as_before():
    page = "export default function Page() {\n  return <p />;\n}\n"
    rule = "t01.admin-without-check"
    assert found({"src/pages/admin/index.tsx": page}, NEXT) == [
        ("src/pages/admin/index.tsx", 1, rule)
    ]
    assert found({"src/pages/admin/index.tsx": page}) == []  # shows nothing from the database


# --- Threat 2, Vite ---

ORDER = """export default function Order() {
  const { id } = useParams();
  useEffect(() => {
    supabase.from("orders").select("*").eq("id", id).single();
  }, [id]);
}
"""


@pytest.mark.parametrize(
    "condition, reported",
    [("auth.uid() = user_id", False), ("(select auth.uid()) = user_id", False), ("true", True)],
)
def test_an_id_from_the_address(condition, reported):
    files = {"src/pages/Order.tsx": ORDER, MIGRATION: TABLES + ADMINS.format(condition)}
    expected = [("src/pages/Order.tsx", 4, "t02.object-by-request-id")] if reported else []
    assert found(files) == expected


def test_ids_without_sql_are_mentioned_once():
    files = {"src/pages/Order.tsx": ORDER, "src/pages/Invoice.tsx": ORDER}
    assert len(found(files)) == 1


# --- Threat 8, Vite ---

PROFILE = """export function Profile({ user }) {
  const [role, setRole] = useState("user");
  const save = async () => {
    await supabase.from("profiles").update({ name, role }).eq("id", user.id);
  };
}
"""
PROFILES = """create table profiles (id uuid primary key, name text, role text);
alter table profiles enable row level security;
"""
OWN = "create policy own on profiles for update to authenticated using (auth.uid() = id){};\n"
GRANT = """revoke update on profiles from authenticated;
grant update ({}) on profiles to authenticated;
"""
TRIGGER = """create function keep_role() returns trigger language plpgsql as $$
begin
  if new.role is distinct from old.role and not is_admin() then raise exception 'no'; end if;
  return new;
end $$;
create trigger keep before update on public.profiles for each row execute function keep_role();
"""


@pytest.mark.parametrize(
    "sql, label",
    [
        (OWN.format(""), Label.DETECT_ONLY),
        (OWN.format("") + GRANT.format("name, role"), Label.DETECT_ONLY),
        # does nothing while the whole table may be updated
        (
            OWN.format("") + "revoke update (role) on profiles from authenticated;",
            Label.DETECT_ONLY,
        ),
        (OWN.format("") + GRANT.format("name"), None),
        (OWN.format("") + TRIGGER, None),
        (OWN.format(" with check (auth.uid() = id and role = 'user')"), None),
        ("create policy a on profiles for update using (has_role(auth.uid(), 'admin'));", None),
        ("create policy a on profiles for update using (in_team(id));", Label.MANUAL_CHECK),
    ],
)
def test_a_role_written_in_the_browser(sql, label):
    findings = scan({"src/components/Profile.tsx": PROFILE, MIGRATION: PROFILES + sql})
    assert [(f.line, f.label) for f in findings] == ([(4, label)] if label else [])


def test_a_role_written_in_the_browser_without_sql():
    [finding] = scan({"src/components/Profile.tsx": PROFILE})
    assert finding.label is Label.MANUAL_CHECK


NEW_USER = """create function handle_new_user() returns trigger security definer as $$
begin
  insert into public.profiles (id, role) values (new.id, {});
  return new;
end $$ language plpgsql;
create trigger t after insert on auth.users for each row execute function handle_new_user();
"""


@pytest.mark.parametrize(
    "sql, label",
    [
        (NEW_USER.format("new.raw_user_meta_data->>'role'"), Label.DETECT_ONLY),
        (NEW_USER.format("coalesce(new.raw_user_meta_data ->> 'role', 'user')"), Label.DETECT_ONLY),
        (NEW_USER.format("'user'"), None),
        ("", Label.MANUAL_CHECK),
    ],
)
def test_a_role_chosen_in_the_sign_up_form(sql, label):
    page = (
        "export default function Auth() {\n"
        '  const [role, setRole] = useState("buyer");\n'
        "  const submit = () =>\n"
        "    supabase.auth.signUp({ email, password, options: { data: { name, role } } });\n"
        "}\n"
    )
    findings = scan({"src/pages/Auth.tsx": page, MIGRATION: sql})
    assert [(f.line, f.label) for f in findings] == ([(4, label)] if label else [])


# --- TanStack Start ---

GUARD = """import { createMiddleware } from "@tanstack/react-start";
export const authMiddleware = createMiddleware({ type: "function" }).server(async ({ next }) => {
  const user = await getCurrentUser();
  if (!user) throw new Error("Unauthorized");
  return next({ context: { user } });
});
export const adminMiddleware = createMiddleware({ type: "function" })
  .middleware([authMiddleware])
  .server(async ({ next, context }) => {
    if (context.user.role !== "admin") throw new Error("Forbidden");
    return next();
  });
"""
USERS = """import { createServerFn } from "@tanstack/react-start";
import { authMiddleware, adminMiddleware } from "@/lib/guard";
const deleteUser = createServerFn({ method: "POST" })
  %s.validator((data: { id: string }) => data)
  .handler(async ({ data, context }) => {
    %sawait db.user.delete({ where: { id: data.id } });
  });
export const Route = createFileRoute("/admin/users")({
  beforeLoad: ({ context }) => {
    if (context.user?.role !== "admin") throw redirect({ to: "/" });
  },
  component: Users,
});
"""


@pytest.mark.parametrize(
    "middleware, check, rule",
    [
        ("", "", "t01.admin-without-check"),
        (".middleware([authMiddleware])", "", "t01.admin-only-signed-in"),
        (".middleware([adminMiddleware])", "", None),
        ("", 'if (context.user.role !== "admin") throw new Error("Forbidden");\n    ', None),
        ("", 'if (data.role !== "admin") throw new Error();\n    ', "t01.admin-check-can-be-faked"),
    ],
)
@pytest.mark.parametrize("path", ["src/routes/admin.users.tsx", "src/routes/_admin/users.tsx"])
def test_admin_server_functions(path, middleware, check, rule):
    files = {path: USERS % (middleware, check), "src/lib/guard.ts": GUARD}
    assert found(files, START) == ([(path, 3, rule)] if rule else [])


def test_a_function_that_an_admin_route_imports():
    function = USERS[: USERS.index("export const Route")] % ("", "")
    route = 'import { deleteUser } from "../lib/users";\nexport const Route = createFileRoute();\n'
    files = {"src/lib/users.ts": function.replace("const d", "export const d", 1)}
    assert ("src/lib/users.ts", 3, "t01.admin-without-check") in found(
        {**files, "src/routes/admin.tsx": route}, START
    )


def test_an_admin_route_that_asks_supabase_itself():
    route = (
        'export const Route = createFileRoute("/admin")({\n'
        '  loader: () => supabase.from("orders").delete(),\n});\n'
    )
    files = {"src/routes/admin.tsx": route, MIGRATION: TABLES + ADMINS.format("true")}
    assert found(files, START) == [("src/routes/admin.tsx", 1, "t01.admin-data-open")]
    files[MIGRATION] = TABLES + ADMINS.format("is_admin()")
    assert found(files, START) == []


SERVER_FN = """export const save = createServerFn({ method: "POST" })
  .middleware([authMiddleware])
  .inputValidator(%s)
  .handler(async ({ data, context }) => {
    await prisma.%s;
  });
"""


@pytest.mark.parametrize(
    "validator, call, rule",
    [
        ("(d: { id: string }) => d", "order.update({ where: { id: data.id }, data: {} })", "t02"),
        (
            "(d: { id: string }) => d",
            "order.update({ where: { id: data.id, userId: context.user.id }, data: {} })",
            None,
        ),
        ("(d: Profile) => d", "user.update({ where: { id: context.user.id }, data })", "t08"),
        (
            "z.object({ name: z.string() })",
            "user.update({ where: { id: context.user.id }, data: data })",
            None,
        ),
        (
            "z.object({ role: z.string() })",
            "user.update({ where: { id: context.user.id }, data: { role: data.role } })",
            "t08",
        ),
    ],
)
def test_data_in_a_server_function_comes_from_the_visitor(validator, call, rule):
    text = SERVER_FN % (validator, call)
    rules = [name.split(".")[0] for *_, name in found({"src/lib/save.ts": text}, START)]
    assert rules == ([rule] if rule else [])


# --- Hostile files ---


@pytest.mark.parametrize("package", [VITE, START])
@pytest.mark.parametrize(
    "unit",
    [
        *('<Route path="/admin" element={<Admin />} />\n', 'import("./a")', '.rpc("a")', "path="),
        *("export function Admin() { A(); }\n", 'x.from("a").update({role:r,', "createServerFn("),
        *("createServerFn().handler(({", "middleware([a", "createServerFn().validator(z."),
    ],
)
def test_hostile_code_is_quick(unit, package):
    text = "export default function A() {\n" + unit * (199_000 // len(unit))
    names = ("src/pages/Admin.tsx", "src/routes/admin.tsx", "src/App.tsx")
    began = time.perf_counter()
    scan(dict.fromkeys(names, text), package)
    assert time.perf_counter() - began < 15


@pytest.mark.parametrize(
    "unit",
    ["(", "()", "a or ", "create policy p{} on orders using (true);\n", "raw_user_meta_data "],
)
def test_hostile_sql_is_quick(unit):
    many = "".join(unit.replace("{}", str(i)) for i in range(400_000 // len(unit)))
    sql = TABLES + "create policy p on orders using (" + many
    files = {**admin_app(sql + ";"), "src/pages/Order.tsx": ORDER}
    files["supabase/migrations/3.sql"] = many
    began = time.perf_counter()
    scan(files)
    assert time.perf_counter() - began < 15
