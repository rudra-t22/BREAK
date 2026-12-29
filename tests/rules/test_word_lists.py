"""The slow rules start with a list of words, so that Semgrep skips files without any of them.

A file must not be able to hide a mistake behind such a list, for example with a lot of text before
or after it.
"""

from pathlib import Path

import pytest

from breaksec.models import Repo
from breaksec.safety import MAX_FILE_BYTES
from breaksec.semgrep_runner import run_semgrep

PRICE = (
    "export async function POST(req) {\n  const body = await req.json();\n"
    "  await stripe.paymentIntents.create({ amount: body.amount, currency: 'usd' });\n"
    "  await db.insert(orders).values({ quantity: body.quantity });\n}\n"
)
PROMPT = (
    "export async function POST(req) {\n  const { tone } = await req.json();\n"
    "  return openai.chat.completions.create({ model: 'x', messages: [\n"
    "    { role: 'system', content: `Write in a ${tone} tone` }] });\n}\n"
)
FILLER = "// " + "x" * 90 + "\n"


@pytest.mark.parametrize("before, after", [(0, 0), (1, 0), (0, 1), (0.5, 0.5)])
def test_padding_hides_nothing(before, after):
    room = MAX_FILE_BYTES - 2_000

    def padded(code):
        lines = room // len(FILLER)
        return FILLER * int(lines * before) + code + FILLER * int(lines * after)

    files = {"app/api/pay/route.js": padded(PRICE), "app/api/ai/route.js": padded(PROMPT)}
    result = run_semgrep(Repo(Path(), files))
    found = {f.rule_id.split(".")[1] for f in result.findings}
    assert found == {"t04", "t05", "t10"} and not result.unparsed
