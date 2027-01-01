"""Threat 6: an order that is free, or that is paid with the visitor's own credits, is fine.

But only if the code refuses everybody else before it marks the order as paid.
"""

from pathlib import Path

import pytest

from breaksec.checks.commerce import t06_paid
from breaksec.models import Repo

CHARGE = (
    "const taken = await db.user.updateMany({ where: { id: me.id, credits: { gte: cost } }, "
    "data: { credits: { decrement: cost } } });"
)
TAKE = "await db.user.update({ where: { id: me.id }, data: { credits: { decrement: cost } } });"
PAID = "await db.order.create({ data: { userId: me.id, status: 'paid' } });"
STOP = "throw new Error('Not paid');"


def reported(body: str) -> bool:
    lines = [
        "const me = await currentUser();",
        "const order = await db.order.findUnique({ where: { id } });",
        "const cost = order.cost;",
        *body.split("\n"),
    ]
    inside = "".join(f"  {line}\n" for line in lines)
    code = f'"use server";\nexport async function buy(id, chosenTotal) {{\n{inside}}}\n'
    return bool(t06_paid.check(Repo(Path(), {"app/actions.ts": code})))


@pytest.mark.parametrize(
    "body",
    [
        f"if (order.total !== 0) {STOP}\n{PAID}",
        f"if (!order || order.totalCents > 0) {{\n  {STOP}\n}}\n{PAID}",
        f"{CHARGE}\nif (taken.count === 0) {STOP}\n{PAID}",
        f"{CHARGE}\nif (!taken.count) {{\n  {STOP}\n}}\n{PAID}",
        f"{CHARGE}\nif (taken.count !== 1) {STOP}\n{PAID}",
        f"if (me.credits < cost) {STOP}\n{TAKE}\n{PAID}",
    ],
)
def test_free_or_paid_with_credits(body: str) -> None:
    assert not reported(body)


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
