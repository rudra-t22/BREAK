"""Threat 6: an order that is free, or that is paid with the visitor's own credits.

BREAK can't tell whether the code refuses everybody else, so it asks. It never says nothing.
"""

import time
from pathlib import Path

import pytest

from breaksec.checks.commerce import t06_paid
from breaksec.models import Finding, Label, Repo

CHARGE = (
    "const taken = await db.user.updateMany({ where: { id: me.id, credits: { gte: cost } }, "
    "data: { credits: { decrement: cost } } });"
)
TAKE = "await db.user.update({ where: { id: me.id }, data: { credits: { decrement: cost } } });"
PAID = "await db.order.create({ data: { userId: me.id, status: 'paid' } });"
STOP = "throw new Error('Not paid');"


def reported(body: str) -> list[Finding]:
    lines = [
        "const me = await currentUser();",
        "const order = await db.order.findUnique({ where: { id } });",
        "const cost = order.cost;",
        *body.split("\n"),
    ]
    inside = "".join(f"  {line}\n" for line in lines)
    code = f'"use server";\nexport async function buy(id, chosenTotal) {{\n{inside}}}\n'
    return t06_paid.check(Repo(Path(), {"app/actions.ts": code}))


@pytest.mark.parametrize(
    "body",
    [
        f"if (order.total !== 0) {STOP}\n{PAID}",
        f"if (!order || order.totalCents > 0) {{\n  {STOP}\n}}\n{PAID}",
        f"{CHARGE}\nif (taken.count === 0) {STOP}\n{PAID}",
        f"{CHARGE}\nif (!taken.count) {{\n  {STOP}\n}}\n{PAID}",
        f"{CHARGE}\nif (taken.count !== 1) {STOP}\n{PAID}",
        f"if (me.credits < cost) {STOP}\n{TAKE}\n{PAID}",
        f"if (cost > me.credits) {{ {STOP} }}\n{TAKE}\n{PAID}",
        f"if (me.credits < 1) {STOP}\n{TAKE}\n{PAID}",
        f"if (me.credits >= cost) {{\n  {TAKE}\n  {PAID}\n}}",
        f"if (order.total > 0) {{\n  return pay(order);\n}}\n{PAID}",
        f"if (order.total > 0) redirect('/pay');\n{PAID}",
    ],
)
def test_free_or_paid_with_credits(body: str) -> None:
    [found] = reported(body)
    assert found.label is Label.MANUAL_CHECK
    assert "BREAK saw" in found.message


@pytest.mark.parametrize(
    "body",
    [
        PAID,
        f"// if (order.total !== 0) {STOP}\n{PAID}",
        f'log("if (order.total > 0)");\n{PAID}',
        f"if (chosenTotal > 0) {STOP}\n{PAID}",  # the browser sends it
        f"if (order.amountPaid > 0) {STOP}\n{PAID}",
        f"if (order.discountTotal > 0) {STOP}\n{PAID}",
        f"{PAID}\nif (order.total > 0) {STOP}",
        # A look at the total that has nothing to do with paying
        f"if (order.total < 5) {STOP}\n{PAID}",
        f"if (order.total <= 0.5) {STOP}\n{PAID}",
        f"if (order.total >= 50) order.freeShipping = true;\n{PAID}",
        f"if (order.total > 100) console.log('big');\n{PAID}",
        f"if (order.total > 0) console.log('return');\n{PAID}",
        f"if (order.total > 0) {{\n  items.map((i) => {{ return i; }});\n}}\n{PAID}",
        f"if (order.total > 0) {{\n  if (strict) return;\n}}\n{PAID}",
        f"if (order.total > 0) {{\n  {PAID}\n}}",
        f"if (order.total === 0) {STOP}\n{PAID}",
        f"if (order.total > 5) {{\n  {PAID}\n}}",
        f"if (me.credits < cost) console.log('few');\n{PAID}",
        f"if (me.credits > cost) {STOP}\n{PAID}",
        f"{CHARGE}\n{PAID}",  # nobody looks whether it worked
        f"{CHARGE}\nif (taken.count === 0) log('odd');\n{PAID}",
        f"{TAKE}\n{PAID}",
    ],
)
def test_without_a_look_at_the_price_it_stays_sure(body: str) -> None:
    [found] = reported(body)
    assert found.label is Label.DETECT_ONLY


def test_many_writes_and_helpers_are_quick() -> None:
    helpers = "".join(f"function h{n}() {{ {'stripe.x(); ' * 300}}}\n" for n in range(60))
    calls = "".join(f"  h{n}();\n" for n in range(60))
    for before in ("", "  if (order.x) y();\n"):
        body = calls + f"{before}  {PAID}\n" * 3_000
        code = f'"use server";\n{helpers}export async function buy(id) {{\n{body}}}\n'
        start = time.perf_counter()
        assert t06_paid.check(Repo(Path(), {"app/actions.ts": code}))
        assert time.perf_counter() - start < 10


@pytest.mark.parametrize(
    "code", ["if (" + "a." * 100_000, "if (total" * 20_000, "stripe.status " * 30_000]
)
def test_hostile_code_is_quick(code: str) -> None:
    start = time.perf_counter()
    reported(f"{code}\n{PAID}")
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize(
    "body",
    [
        PAID,
        f"// if (order.total !== 0) {STOP}\n{PAID}",
        f"if (order.total !== 0) console.log('return');\n{PAID}",
        f"if (order.total === 0) {STOP}\n{PAID}",
        f"if (order.total > 100) {STOP}\n{PAID}",
        f"if (strict && order.total > 0) {STOP}\n{PAID}",
        f"if (strict) {{\n  if (order.total > 0) {STOP}\n}}\n{PAID}",
        f"if (chosenTotal > 0) {STOP}\n{PAID}",
        f"{PAID}\nif (order.total > 0) {STOP}",
        f"{CHARGE}\n{PAID}",
        f"{CHARGE}\nif (taken.count > 0) {STOP}\n{PAID}",
        f"{CHARGE}\n{PAID}\nif (taken.count === 0) {STOP}",
        f"{CHARGE}\nif (order.count === 0) {STOP}\n{PAID}",
        f"{TAKE}\n{PAID}",
        f"if (me.credits < cost) {STOP}\n{PAID}",  # looked, but took nothing
        f"{CHARGE.replace('{ gte: cost }', '{ gt: 0 }')}\nif (taken.count === 0) {STOP}\n{PAID}",
    ],
)
def test_paid_without_paying_is_still_reported(body: str) -> None:
    assert reported(body)
