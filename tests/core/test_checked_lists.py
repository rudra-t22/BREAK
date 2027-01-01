"""Threat 5: a test of a whole list makes the quantities after it a question, and no more."""

import time
from pathlib import Path

import pytest

from breaksec.checks.commerce import t05_checked_lists
from breaksec.models import Repo

TOTAL = "const total = items.reduce((sum, item) => sum + prices[item.id] * item.quantity, 0);"
STOP = "return Response.json({ error: 'Bad cart' }, { status: 400 });"


def asks(body: str) -> bool:
    """Is there a mark for the quantity in TOTAL?"""
    body = f"  {body}".replace("\n", "\n  ").replace("  }\n  export", "}\nexport")
    code = f"export async function POST(request) {{\n{body}\n}}\n"
    found = t05_checked_lists.check(Repo(Path(), {"app/api/buy/route.js": code}))
    return any(f.start < code.index(TOTAL) + len(TOTAL) <= f.end for f in found if TOTAL in code)


@pytest.mark.parametrize(
    "check",
    [
        f"if (items.some((i) => i.quantity < 1)) {STOP}",
        f"if (!Array.isArray(items) || items.some((i) => !(i.quantity > 0))) {{\n  {STOP}\n}}",
        f"if (items.some(({{ quantity }}) => !Number.isInteger(quantity) || quantity <= 0)) {STOP}",
        f"if (!items.every((i) => Number.isInteger(i.quantity) && i.quantity >= 1)) {STOP}",
        f"const bad = items.find((i) => i.quantity < MIN_QUANTITY);\nif (bad) {STOP}",
        f"for (const i of items) {{\n  if (i.quantity < 1) {STOP}\n}}",
        "for (const { id, quantity } of items) {\n"
        "  if (!id || quantity < 1) throw new Error('no');\n}",
    ],
)
def test_a_tested_list_is_a_question(check: str) -> None:
    assert asks(f"{check}\n{TOTAL}")


@pytest.mark.parametrize(
    "check",
    [
        "",
        f"// if (items.some((i) => i.quantity < 1)) {STOP}",
        'const help = "if (items.some((i) => i.quantity < 1)) return";',
        f"if (items.some((i) => i.quantity > 20)) {STOP}",
        f"if (items.length < 1) {STOP}",
        f"for (const i of items) {{\n  if (!i.quantity) {STOP}\n}}",
    ],
)
def test_without_a_lowest_value_it_stays_a_mistake(check: str) -> None:
    assert not asks(f"{check}\n{TOTAL}")


def test_a_test_after_it_or_in_another_function_says_nothing() -> None:
    check = f"if (items.some((i) => i.quantity < 1)) {STOP}"
    assert not asks(f"{TOTAL}\n{check}")
    assert not asks(f"{TOTAL}\n}}\nexport function last(items) {{\n{check}")


@pytest.mark.parametrize(
    "code",
    [
        "items.some((i) => i.q < 1);\n" * 8_000,
        "for (const a of b) " * 11_000 + "{ a < 1 }",
        "x < 1;" + "for(" * 50_000,
        "x < 1; a.some(" * 15_000,
        "x <" + " a" * 100_000 + "min",
        "x <" + "a" * 200_000 + "min",
    ],
)
def test_hostile_code_is_quick(code: str) -> None:
    start = time.perf_counter()
    asks(code)
    assert time.perf_counter() - start < 5
