"""Fast checks of when the threat 5 fixer patches, and when it must refuse. No Semgrep needed."""

from pathlib import Path

import pytest

from breaksec.fixers.commerce.t05_quantity_schema import RULES, fix
from breaksec.models import Finding, Label, Repo

ZOD = 'import { z } from "zod";\n'
FIELD = "quantity: z.number()"
SCHEMA = f"const orderSchema = z.object({{ {FIELD} }});\n"


def run(text, **others):
    files = {"lib/order.ts": text} | {f"app/{name}.tsx": code for name, code in others.items()}
    at = text.index("quantity:")
    end = text.index(")", at) + 1
    finding = Finding(RULES[0], "lib/order.ts", 1, "", "", Label.AUTO_FIX, "", "", at, end)
    result = fix(Repo(Path(), files), finding)
    return result and result.new_text


def test_adds_a_lower_limit():
    assert run(ZOD + SCHEMA) == ZOD + SCHEMA.replace(FIELD, f"{FIELD}.int().positive()")


@pytest.mark.parametrize(
    "text",
    [
        SCHEMA,  # we don't know what z is
        'import { z } from "zod/mini";\n' + SCHEMA,  # has no .int()
        ZOD + SCHEMA.replace("z.number()", "z.coerce.number()"),
        ZOD + SCHEMA.replace("z.number()", "z.number({ error: 'x' })"),
    ],
)
def test_refuses_other_schemas(text):
    assert run(text) is None


@pytest.mark.parametrize(
    "elsewhere",
    [
        "<p>Price per kg</p>",
        "const quantity = parseFloat(input.quantity);",
        '<input type="number" step="0.1" />',
        "if (quantity === 0) removeFromCart(id);",
        "const [line] = useState({ quantity: 0 });",
    ],
)
def test_refuses_if_the_shop_may_use_other_quantities(elsewhere):
    assert run(ZOD + SCHEMA, page=elsewhere) is None
    assert run(ZOD + SCHEMA, page="if (quantity === 0.5) {}") is not None
