"""A webhook without a signature check: threat 6 reports it. Threat 2 may ask its question too,
because the name of an event in the code doesn't show who calls it."""

import json
from pathlib import Path

import cases
import pytest

from breaksec.models import Repo

PAID = '{ where: { id: event.data.object.metadata.orderId }, data: { state: "sent" } }'
START = 'import express from "express";\nconst app = express();\napp.use(express.json());\n'
HOOK = (
    START + 'app.post("/hooks/stripe", async (req, res) => {\n  const event = req.body;\n'
    '  if (event.type === "checkout.session.completed") {\n'
    f"    await prisma.order.update({PAID});\n  }}\n  res.end();\n}});\n"
)
SWITCH = HOOK.replace(
    'if (event.type === "checkout.session.completed") {',
    'switch (event.type) { case "invoice.paid":',
)
NEXT = (
    "export async function POST(req) {\n  const event = await req.json();\n"
    f'  if (event.type === "invoice.paid") await prisma.order.update({PAID});\n'
    "  return new Response();\n}\n"
)
CLOSE = (
    'app.post("/orders/:id/close", async (req, res) => {\n'
    '  await prisma.order.update({ where: { id: req.params.id }, data: { state: "closed" } });\n'
    "  res.end();\n});\n"
)


def scan(path, code):
    packages = {"express": "4.21.2"} if path.startswith("server") else {"next": "15.5.0"}
    manifest = json.dumps({"dependencies": packages | {"@prisma/client": "6.1.0"}})
    repo = Repo(Path(), {"package.json": manifest, path: code})
    found = cases.scan_cases([cases.Case(Path("x"), {"safe": repo}, {})])[Path("x"), "safe"]
    return [f.rule_id.split(".")[1] for f in found]


@pytest.mark.parametrize(
    ("path", "code"),
    [("server.js", HOOK), ("server.js", SWITCH), ("app/api/stripe-webhook/route.js", NEXT)],
)
def test_the_missing_signature_is_reported(path, code):
    assert "t06" in scan(path, code)


@pytest.mark.parametrize(
    "code",
    [
        HOOK + CLOSE,
        START + CLOSE.replace("  res.end()", '  // event.type === "invoice.paid"\n  res.end()'),
        START + CLOSE.replace("  res.end()", '  log("event.type", "invoice.date");\n  res.end()'),
        START + CLOSE.replace("app.post", "app.patch").replace(
            "  res.end()", '  if (req.body.type === "invoice.paid") log(1);\n  res.end()'
        ),
    ],
)  # fmt: skip
def test_other_code_still_has_to_ask_whose_order_it_is(code):
    assert "t02" in scan("server.js", code)
