"""Fast tests of the Python checks for threats 6 and 7. No Semgrep needed."""

import time
from pathlib import Path

import pytest

from breaksec.checks.commerce import t06_paid, t06_webhooks, t07_redemptions
from breaksec.checks.commerce._code import without_comments
from breaksec.models import Repo
from breaksec.semgrep_runner import run_semgrep

ROUTE = "app/api/webhooks/stripe/route.ts"


def webhook(body, path=ROUTE, **others):
    text = "export async function POST(request) {\n" + body + "\n}\n"
    files = {path: text} | {f"lib/{name}.ts": code for name, code in others.items()}
    return [f.rule_id.split(".")[-1] for f in t06_webhooks.check(Repo(Path(), files))]


READ = "const event = await request.json();"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (READ, ["webhook-not-verified"]),
        (f"// stripe.webhooks.constructEvent(body)\n{READ}", ["webhook-not-verified"]),
        ("const event = stripe.webhooks.constructEvent(await request.text(), s, k);", []),
        ("const event = new Webhook(secret).verify(await request.text(), headers);", []),
        (f"{READ} const real = await stripe.events.retrieve(event.id);", []),
        (f"if (key !== process.env.WEBHOOK_SECRET) return; {READ}", []),
        (f"{READ} jwt.verify(token, key);", ["webhook-not-verified"]),
        ("return handle(request);", ["webhook-check-not-found"]),
        (
            "const e = constructEvent(a, b, c); let event = JSON.parse(a);",
            ["webhook-check-skippable"],
        ),
    ],
)
def test_webhooks(body, expected):
    assert webhook(body) == expected


def test_a_slash_and_a_star_are_not_always_a_comment():
    lines = ['const clean = (u) => u.replace(/\\/*$/, "");', "const files = <p>image/*</p>;"]
    for line in lines:
        assert webhook(f"{line}\n{READ}\n/* end */") == ["webhook-not-verified"]
        assert redemptions(f"{line}\n{INSERT}\n/* end */") == 1


def test_the_check_may_be_in_an_imported_file():
    body = 'import { handle } from "@/lib/pay";\nreturn handle(await request.text());'
    checks = "stripe.webhooks.constructEvent(body, signature, secret)"
    assert webhook(body, pay=checks) == []
    assert webhook(body, other=checks) == ["webhook-check-not-found"]


def test_only_payment_webhooks():
    assert webhook(READ, path="app/api/webhooks/github/route.ts") == []
    assert webhook(READ, path="lib/webhooks/stripe.ts") == []  # nobody can call this file
    event = READ + ' if (event.type === "invoice.paid") {}'
    assert webhook(event, path="app/api/hook/route.ts") == ["webhook-not-verified"]


INSERT = 'supabase.from("coupon_redemptions").insert({ user })'


def redemptions(code, **files):
    repo = Repo(Path(), {"a.ts": code} | {k.replace("_", "."): v for k, v in files.items()})
    return len(t07_redemptions.check(repo))


def test_redemption_rows():
    assert redemptions(INSERT) == 1
    assert redemptions(INSERT + "; if (error.code === '23505') {}") == 0
    assert redemptions("// " + INSERT) == 0
    index = "create unique index on coupon_redemptions (user_id, coupon_id);"
    assert redemptions(INSERT, a_sql=index) == 0
    assert redemptions(INSERT, a_sql=f"-- {index}") == 1
    assert redemptions(INSERT, a_sql="create table coupon_redemptions (id uuid primary key);") == 1
    model = "model CouponRedemption {\n  id Int @id\n  user Int\n%s}\n"
    create = "await prisma.couponRedemption.create({ data })"
    assert redemptions(create, schema_prisma=model % "") == 1
    assert redemptions(create, schema_prisma="\n" + model % "  @@unique([user, coupon])\n") == 0


def test_comments_are_blanked_but_text_is_not():
    code = "a('https://x'); // b\n/* c\n */ `// d`; /* e"
    clean = without_comments(code)
    assert clean == "a('https://x');     \n    \n    `// d`;     "


@pytest.mark.parametrize(
    "unit", ["/*", "'", "`", "\\", "a", "valid", "export {", "event: ", "from '", "\n", "a.from("]
)
def test_hostile_files_are_fast(unit):
    text = "// \nexport const x = 'stripe-signature';\nexport default a;\n"
    text += unit * (200_000 // len(unit))
    repo = Repo(Path(), {ROUTE: text, "a.sql": text, "b.prisma": text})
    start = time.process_time()
    t06_webhooks.check(repo)
    t07_redemptions.check(repo)
    assert time.process_time() - start < 3


def test_a_long_comment_does_not_hide_a_quantity():
    code = (
        "export async function POST(req) {\n"
        "  const body = await req.json();\n"
        "  return product.price * (body.quantity /*%s*/);\n"
        "}\n"
    )
    result = run_semgrep(Repo(Path(), {"app/api/buy/route.ts": code % ("a" * 150_000)}))
    assert ("breaksec.t05.unchecked-quantity", 3) in {(f.rule_id, f.line) for f in result.findings}


def lines(check, files):
    return [(f.path, f.line) for f in check.check(Repo(Path(), files))]


PAGE = "app/success/page.tsx"
GRANTS = (
    'import { grant } from "@/lib/billing";\n'
    "export default async function Page() {\n  await grant((await getUser()).id);\n}\n"
)
GRANT = (
    "export async function grant(id) {\n"
    '  await supabase.from("profiles").update({ is_pro: true }).eq("id", id);\n}\n'
)


def test_paid_in_a_helper_counts_only_if_a_visitor_can_reach_it():
    assert lines(t06_paid, {PAGE: GRANTS, "lib/billing.ts": GRANT}) == [("lib/billing.ts", 2)]
    assert lines(t06_paid, {"lib/billing.ts": GRANT}) == []


def test_the_proof_may_be_in_a_helper():
    page = (
        'import { paid } from "@/lib/pay";\n'
        "export default async function Page({ searchParams }) {\n"
        "  if (!(await paid(searchParams.id))) return null;\n"
        '  await prisma.order.update({ where: { id: 1 }, data: { status: "paid" } });\n}\n'
    )
    pay = (
        "export async function paid(id) {\n"
        "  const s = await stripe.checkout.sessions.retrieve(id);\n"
        '  return s.payment_status === "paid";\n}\n'
    )
    assert lines(t06_paid, {PAGE: page, "lib/pay.ts": pay}) == []
    hollow = "export async function paid(id) {\n  return !!id;\n}\n"
    assert lines(t06_paid, {PAGE: page, "lib/pay.ts": hollow}) == [(PAGE, 4)]


def test_a_confirmed_booking_is_about_money_only_if_the_app_takes_money():
    code = (
        "export async function POST() {\n"
        '  await supabase.from("reservations").update({ status: "confirmed" });\n}\n'
    )
    path = "app/api/book/route.ts"
    assert lines(t06_paid, {path: code}) == []
    assert lines(t06_paid, {path: code, "lib/pay.ts": 'import S from "stripe";'}) == [(path, 2)]


@pytest.mark.parametrize(
    ("file", "schema", "found"),
    [
        ("s.prisma", "model PromoRedemption {\n  id String @id\n  user String\n}\n", 1),
        ("s.prisma", "model User {\n  email String @unique\n  x PromoRedemption[]\n}\n", 1),
        ("s.prisma", "model PromoRedemption {\n  id Int @id\n  @@unique([a, b])\n}\n", 0),
        (
            "s.sql",
            "create table promos (code text unique);\ncreate table promo_redemptions (x int);",
            1,
        ),
        (
            "s.sql",
            "create table promo_redemptions (id int generated always as identity primary key);",
            1,
        ),
        ("s.sql", "create table promo_redemptions (user_id uuid primary key);", 0),
        (
            "s.sql",
            "create table promo_redemptions (id int);\n"
            "alter table only public.promo_redemptions add unique (a);",
            0,
        ),
        ("s.sql", "create unique index i on public.promo_redemptions (a, b);", 0),
    ],
)
def test_a_unique_rule_counts_only_for_its_own_table(file, schema, found):
    code = "await prisma.promoRedemption.create({ data })"
    assert len(t07_redemptions.check(Repo(Path(), {"a.ts": code, file: schema}))) == found


@pytest.mark.parametrize(
    "unit",
    [
        '.from("orders").update(',
        "a.b.update({data:",
        "db.update(a).set({",
        'rpc("a",',
        "const x = ",
        "{",
        "(",
        "a(",
        "isPaid(",
        "export function f(){a()}\n",
        'export async function POST(){a.from("orders").update({paid:true})}\n',
    ],
)
def test_many_database_calls_are_fast(unit):
    text = "export const x = 'stripe-signature';\n" + unit * (200_000 // len(unit))
    repo = Repo(Path(), {ROUTE: text, "app/x/route.ts": text[40:], "a.sql": text})
    start = time.process_time()
    for check in (t06_paid, t06_webhooks, t07_redemptions):
        check.check(repo)
    assert time.process_time() - start < 5


@pytest.mark.parametrize(
    ("client", "reported"),
    [("getSupabaseAdmin", True), ("getAdminClient", True), ("requireAdmin", False)],
)
def test_a_database_client_is_not_a_staff_check(client, reported):
    write = f'await {client}();\nawait db.from("orders").update({{ status: "paid" }}).eq("id", id);'
    page = f"export default async function Page({{ searchParams }}) {{\n{write}\n}}\n"
    assert bool(t06_paid.check(Repo(Path(), {"app/success/page.tsx": page}))) is reported
    assert bool(webhook(f"{READ}\n{write}")) is reported


def test_another_method_in_a_webhook_file_is_checked():
    text = (
        "export async function PUT(req) {\n"
        "  const { id } = await req.json();\n"
        '  await prisma.order.update({ where: { id }, data: { status: "paid" } });\n'
        "}\n"
    )
    assert [f.line for f in t06_paid.check(Repo(Path(), {ROUTE: text}))] == [3]


# --- Fourth review: ordinary code that hid a real bug --------------------------------------

UPDATE = 'await prisma.order.update({ where: { id }, data: { status: "paid" } });'


def paid(text, path="app/api/finish/route.ts"):
    return [f.rule_id for f in t06_paid.check(Repo(Path(), {path: text}))]


def route(body):
    start = "export async function POST(req) {\n  const { id, amount } = await req.json();\n"
    return f"{start}{body}\n}}\n"


def test_the_message_of_a_webhook_does_not_prove_itself():
    helper = (
        "async function fulfil(session) {\n"
        '  if (session.payment_status !== "paid") return;\n'
        '  await prisma.order.update({ where: { id: session.id }, data: { status: "paid" } });\n'
        "}\n"
    )
    assert webhook(f"{READ}\nawait fulfil(event.data.object);\n}}\n{helper}function end() {{") == [
        "webhook-not-verified"
    ]
    # Nor does a check in another method, or a check of something else.
    get = "export async function GET() {\n  await requireAdmin();\n"
    assert webhook(f"{READ}\n}}\n{get}") == ["webhook-not-verified"]
    assert webhook(f"{READ}\nawait addressApi.verify(event.address);") == ["webhook-not-verified"]


@pytest.mark.parametrize("name", ["finishOrder", "confirmPayment", "verifyPayment"])
def test_a_name_does_not_prove_a_payment(name):
    assert paid(f'"use server";\nexport async function {name}(id) {{\n  {UPDATE}\n}}\n', "app/a.ts")


@pytest.mark.parametrize(
    "line",
    [
        'if (amount <= 0) return new Response("bad", { status: 400 });',
        'sendMail(getAdminEmail(), "new order");',
        "const user = await prisma.user.findFirst({ select: { isAdmin: true } });",
        'if (message.role === "user") return;',
        'const { data: order } = await supabase\n    .from("orders")\n    .select()\n'
        '    .single();\n  if (order.status === "completed") return;',
    ],
)
def test_ordinary_lines_do_not_prove_a_payment(line):
    assert paid(route(f"  {line}\n  {UPDATE}"))


@pytest.mark.parametrize(
    "line",
    ["if (total === 0) {", 'if (user.role === "admin") {', "if (await getAdminUser()) {"],
)
def test_free_orders_and_staff_are_fine(line):
    assert not paid(route(f"  {line}\n  {UPDATE}\n  }}"))


@pytest.mark.parametrize(
    "export",
    [
        "export default handler;",
        "export default withAuth(handler);",
        "export const POST = withAuth(handler);",
        "export { handler as POST };",
    ],
)
def test_handlers_that_are_exported_later(export):
    text = route(f"  {UPDATE}").replace("export async function POST", "async function handler")
    assert paid(f"{text}\n{export}\n")


def test_a_helper_that_the_webhook_does_not_use_proves_nothing():
    helper = (
        "async function refund(id) {\n  const s = await stripe.checkout.sessions.retrieve(id);\n"
        '  if (s.payment_status !== "paid") return;\n}\n'
    )
    assert webhook(f"{READ}\n}}\n{helper}function end() {{") == ["webhook-not-verified"]
    assert webhook(f"{READ}\nawait refund(event.id);\n}}\n{helper}function end() {{") == []


LOAD = 'const order = await getOrder(id);\n  if (order.status !== "completed") return;'


@pytest.mark.parametrize(
    ("answer", "reported"),
    [("prisma.order.findUnique({ where: { id } })", True), ("stripe.orders.retrieve(id)", False)],
)
def test_our_own_order_from_a_helper_proves_nothing(answer, reported):
    helper = f"async function getOrder(id) {{\n  return {answer};\n}}\n"
    assert bool(paid(route(f"  {LOAD}\n  {UPDATE}") + helper)) is reported


def test_a_method_that_a_visitor_can_reach():
    service = f"export const orderService = {{\n  async finish(id) {{\n    {UPDATE}\n  }},\n}};\n"
    use = 'import { orderService } from "@/lib/orders";\n'
    files = {"lib/orders.ts": service, "app/api/x/route.ts": use + route("  await F(id);")}

    def found(call):
        texts = {path: text.replace("F(id)", call) for path, text in files.items()}
        return [f.path for f in t06_paid.check(Repo(Path(), texts))]

    assert found("orderService.finish(id)") == ["lib/orders.ts"]
    assert found("other.finish(id)") == []
    assert found("requireAdmin();\n  await orderService.finish(id)") == []


COUPON = "const coupon = await prisma.coupon.findUnique({ where: { code } });\n"


@pytest.mark.parametrize(
    "body",
    [
        "await prisma.order.create({ data: { userId } });\n"
        "await prisma.coupon.update({ where: { id }, data: { used: true } });",
        "await prisma.coupon.update({ where: { id }, data: { ...meta, used: true } });",
        'await supabase.from("coupons").update({ used: true }).eq("id", id).gt("expires_at", now);',
        'await supabase.rpc("warehouse_reserve", { id });\n'
        "await prisma.coupon.update({ where: { id }, data: { used: true } });",
        "await db.transaction(async (tx) => {\n  const [c] = await tx.select().from(coupons);\n"
        "  await tx.update(coupons).set({ used: true }).where(eq(coupons.id, id));\n});",
    ],
)
def test_nothing_here_stops_a_second_use(body):
    schema = "model Order {\n  id Int @id\n  stripeSessionId String? @unique\n}\n"
    files = {"app/api/redeem/route.ts": route(COUPON + body), "schema.prisma": schema}
    assert t07_redemptions.check(Repo(Path(), files))


def test_repeated_work_is_quick():
    blank = "\n" * 80_000
    many = "".join(
        f"  await prisma.a{n}.update({{ where: {{ id }}, data }});\n" for n in range(200)
    )
    keys = ", ".join(f"k{n}: 1" for n in range(20_000))
    calls = " ".join(f"help{n}();" for n in range(40))
    helpers = "".join(f"export function help{n}() {{ {calls} }}\n" for n in range(40))
    files = {
        "a.ts": "const a=f(b)\n" * 14_000,
        "app/b.ts": f'"use server";\nexport async function b(id) {{\n{blank}{many}}}\n',
        "app/c.ts": '"use server";\nexport async function c(id) {\n'
        f"  const data = {{ {keys} }};\n{many}}}\n",
        "lib/help.ts": helpers,
    }
    for n in range(20):
        names = ", ".join(f"help{i}" for i in range(40))
        files[f"app/r{n}/route.ts"] = f'import {{ {names} }} from "@/lib/help";\n' + route(
            f"  {calls}\n  {UPDATE}"
        )
    start = time.process_time()
    for module in (t06_paid, t06_webhooks, t07_redemptions):
        module.check(Repo(Path(), files))
    assert time.process_time() - start < 30


# --- Express: the webhook is a route, and the check can run before the handler ---

EXPRESS = 'import express from "express";\nconst app = express();\n'
MARK_PAID = 'await db.update(orders).set({ status: "paid" }).where(eq(orders.id, id));'


def express_findings(code, **files):
    others = {f"{name}.ts": text for name, text in files.items()}
    repo = Repo(Path(), {"index.ts": EXPRESS + code, **others})
    checks = (t06_paid, t06_webhooks, t07_redemptions)
    return sorted(f.rule_id.split(".")[-1] for check in checks for f in check.check(repo))


@pytest.mark.parametrize(
    ("middle", "body", "expected"),
    [
        ("", "const event = req.body;", ["webhook-not-verified"]),
        ("", "const event = stripe.webhooks.constructEvent(req.body, s, k);", []),
        ("verifyStripe, ", "const event = req.event;", []),
        ("", "await Hooks.run(req.body, s);", []),
    ],
)
def test_express_webhooks(middle, body, expected):
    code = (
        'import { Hooks } from "./hooks";\n'
        "const verifyStripe = (req, res, next) => {\n"
        "  req.event = stripe.webhooks.constructEvent(req.body, s, k);\n  next();\n};\n"
        f'app.post("/webhooks/stripe", {middle}async (req, res) => {{ {body} {MARK_PAID} }});'
    )
    hooks = (
        "export class Hooks {\n  static async run(payload, signature) {\n"
        "    const event = stripe.webhooks.constructEvent(payload, signature, k);\n  }\n}\n"
    )
    assert express_findings(code, hooks=hooks) == expected


def test_paid_in_an_express_route():
    route = 'app.post("/api/orders/:id/done", {}async (req, res) => {{ {} }});'
    assert express_findings(route.format("", MARK_PAID)) == ["paid-without-proof"]
    assert express_findings(route.format("isAuthenticated, ", MARK_PAID)) == ["paid-without-proof"]
    assert express_findings(route.format("requireAdmin, ", MARK_PAID)) == []


@pytest.mark.parametrize(
    "code",
    [
        f'app.post("/webhook/stripe", async (req, res) => {{ {MARK_PAID} }});\n' * 5_000,
        'app.post("/x", (req) => {' + "s.f(req.body);" * 20_000 + "});",
        'app.post("/x", (req) => {' + "a.b(" * 50_000,
    ],
)
def test_hostile_express_files_stay_fast(code):
    started = time.process_time()
    express_findings(code)
    assert time.process_time() - started < 10


# --- Values that go through a helper (threats 4 and 5) ---

HELPER = "export async function reserve(id, count) {{ {} const cost = lamp.price * count; }}\n"


def through_helper(call, helper):
    files = {
        "app/api/lamps/route.ts": 'import { reserve } from "@/lib/lamps";\n'
        f"export async function POST(req) {{\n{call}\n}}\n",
        "lib/lamps.ts": helper,
    }
    return [f.rule_id for f in t07_redemptions.check(Repo(Path(), files))]


@pytest.mark.parametrize(
    "call, limit, expected",
    [
        ("const { id, count } = await req.json(); return reserve(id, count);", "", 1),
        ("const body = await req.json(); return reserve(body.id, Number(body.count));", "", 1),
        ("const { id, count } = await req.json(); return reserve(id, 1);", "", 0),
        ("const cart = await loadCart(); return reserve(cart.id, cart.count);", "", 0),
        (
            "const { id, count } = await req.json(); return reserve(id, count);",
            "if (count < 1) x();",
            0,
        ),
        (
            "const { id, count } = await req.json(); checkCount(count > 0); reserve(id, count);",
            "",
            0,
        ),
    ],
)
def test_a_quantity_in_a_helper(call, limit, expected):
    found = through_helper(call, HELPER.format(limit))
    assert found == ["breaksec.t05.quantity-through-helper"] * expected


@pytest.mark.parametrize(
    "helper",
    [
        "export function reserve(a) {" + "for (const b of a) x.price * b.c;" * 20_000 + "}",
        "export function reserve(a) {" + "reserve(a);" * 20_000 + "}",
        "export function reserve(a) {" + "a * " * 50_000 + "}",
        "export function reserve(a) {" + "if (" * 50_000 + "}",
        "export function reserve(" + "a," * 100_000 + ") {}",
    ],
)
def test_hostile_helpers_are_fast(helper):
    start = time.process_time()
    through_helper("const a = await req.json();" + "reserve(a);" * 5_000, helper)
    assert time.process_time() - start < 10


@pytest.mark.parametrize(
    "unit",
    [
        "if (x.a) ",
        'db.ref("a/b").update({ a: 1 });',
        "ref(",
        'update(ref(db, "a"), ',
        "votes: a + 1,",
    ],
)
def test_hostile_flags_and_trees_are_fast(unit):
    text = "export async function POST(req) {\n" + unit * (200_000 // len(unit)) + "\n}\n"
    start = time.process_time()
    t07_redemptions.check(Repo(Path(), {"app/api/x/route.ts": text}))
    assert time.process_time() - start < 5
