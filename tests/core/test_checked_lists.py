"""Threat 5: a check of a whole list counts, in the ways that people write it.

And it doesn't count if it is about something else, if nobody listens to its answer, or if it
comes too late.
"""

from pathlib import Path

import pytest

from breaksec.checks.commerce import t05_checked_lists
from breaksec.models import Repo

TOTAL = "const total = items.reduce((sum, item) => sum + prices[item.id] * item.quantity, 0);"
LOOP = "let total = 0;\nfor (const line of items) {\n  total += prices[line.id] * line.quantity;\n}"
STOP = "return Response.json({ error: 'Bad cart' }, { status: 400 });"


def marked(body: str) -> list[str]:
    """The quantities that are proven to be fine."""
    code = f"export async function POST(request) {{\n{body}\n}}\n"
    found = t05_checked_lists.check(Repo(Path(), {"app/api/buy/route.js": code}))
    return [code[f.start : f.end] for f in found]


@pytest.mark.parametrize(
    "check",
    [
        f"if (items.some((i) => i.quantity < 1)) {STOP}",
        f"if (!Array.isArray(items) || items.some((i) => !(i.quantity > 0))) {{\n  {STOP}\n}}",
        f"if (items.some(({{ quantity }}) => !Number.isInteger(quantity) || quantity <= 0)) {STOP}",
        f"if (!items.every((i) => Number.isInteger(i.quantity) && i.quantity >= 1)) {STOP}",
        f"if (!(items.length && items.every((i) => i.quantity > 0))) {STOP}",
        f"const fine = items.length > 0 && items.every((i) => i.quantity > 0);\nif (!fine) {STOP}",
        f"const bad = items.find((i) => i.quantity < MIN_QUANTITY);\nif (bad) {STOP}",
        f"for (const i of items) {{\n  if (i.quantity < 1) {STOP}\n}}",
        "for (const { id, quantity } of items) {\n"
        "  if (!id || quantity < 1) throw new Error('no');\n}",
    ],
)
def test_a_checked_list_is_fine(check: str) -> None:
    assert marked(f"{check}\n{TOTAL}") == ["item.quantity"]
    assert marked(f"{check}\n{LOOP}") == ["line.quantity"]


def test_other_ways_to_use_the_checked_list() -> None:
    check = f"if (items.some((i) => i.quantity < 1)) {STOP}\n"
    assert marked(check + "items.map(({ id, quantity }) => prices[id] * quantity);") == ["quantity"]
    assert marked(check + "save(prices[0] * items[0].quantity);") == ["items[0].quantity"]
    assert marked(
        check
        + "const one = items.find((i) => i.id === 1);\nsave(one.price * Number(one.quantity));"
    ) == ["Number(one.quantity)", "one.quantity"]
    counts = f"if (Object.values(counts).some((n) => n < 1)) {STOP}\n"
    assert marked(counts + "save(price * counts[id]);") == ["counts[id]"]


@pytest.mark.parametrize(
    "check",
    [
        "",
        f"// if (items.some((i) => i.quantity < 1)) {STOP}",
        'const help = "if (items.some((i) => i.quantity < 1)) return";',
        f"if (items.some((i) => i.quantity > 20)) {STOP}",
        f"if (items.some((i) => i.size < 1)) {STOP}",
        f"if (gifts.some((i) => i.quantity < 1)) {STOP}",
        f"if (items.some((i) => gift.quantity < 1)) {STOP}",
        "if (items.some((i) => i.quantity < 1)) console.warn('odd');",
        "if (items.some((i) => i.quantity < 1)) {\n  log('return');\n}",
        "if (items.some((i) => i.quantity < 1)) {\n  if (strict) return;\n}",
        "if (items.some((i) => i.quantity < 1)) {\n  items.forEach((i) => { return 1; });\n}",
        "items.some((i) => i.quantity < 1);",
        f"if (strict && items.some((i) => i.quantity < 1)) {STOP}",
        f"if (strict) {{\n  if (items.some((i) => i.quantity < 1)) {STOP}\n}}",
        f"if (items.some((i) => i.gift && i.quantity < 1)) {STOP}",
        f"if (!items.some((i) => i.quantity > 0)) {STOP}",  # one good item is enough
        f"if (items.every((i) => i.quantity < 1)) {STOP}",
        f"const fine = items.every((i) => i.quantity > 0);\nif (fine) {STOP}",
        f"const fine = loose || items.every((i) => i.quantity > 0);\nif (!fine) {STOP}",
        "for (const i of items) {\n  if (i.quantity < 1) continue;\n}",
        f"for (const i of items) {{\n  if (i.free) continue;\n  if (i.quantity < 1) {STOP}\n}}",
        f"for (const i of items) {{\n  if (i.free) {{\n    if (i.quantity < 1) {STOP}\n  }}\n}}",
        f"if (items.some((i) => i.quantity < 1)) {STOP}\nitems = other;",
        f"if (items.some((i) => i.quantity < 1)) {STOP}\nitems.push(other);",
        f"if (items.some((i) => i.quantity < 1)) {STOP}\nitems[0].quantity = other;",
    ],
)
def test_a_check_that_does_not_protect_is_no_proof(check: str) -> None:
    assert marked(f"{check}\n{TOTAL}") == []


def test_a_check_after_the_calculation_is_too_late() -> None:
    assert marked(f"{TOTAL}\nif (items.some((i) => i.quantity < 1)) {STOP}") == []
