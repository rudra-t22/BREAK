"""Fast tests of the Python checks for threats 6 and 7. No Semgrep needed."""

import time
from pathlib import Path

import pytest

from breaksec.checks.commerce import t06_webhooks, t07_redemptions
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
    start = time.monotonic()
    t06_webhooks.check(repo)
    t07_redemptions.check(repo)
    assert time.monotonic() - start < 3


def test_a_long_comment_does_not_hide_a_quantity():
    code = (
        "export async function POST(req) {\n"
        "  const body = await req.json();\n"
        "  return product.price * (body.quantity /*%s*/);\n"
        "}\n"
    )
    result = run_semgrep(Repo(Path(), {"app/api/buy/route.ts": code % ("a" * 150_000)}))
    assert ("breaksec.t05.unchecked-quantity", 3) in {(f.rule_id, f.line) for f in result.findings}
