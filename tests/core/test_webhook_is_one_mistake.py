"""A webhook without a signature check: threat 6 is sure. What threat 2 adds is only a question."""

import json
from pathlib import Path

import cases
import pytest

from breaksec.models import Label, Repo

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
    return {(f.rule_id.split(".")[1], f.label) for f in found}


@pytest.mark.parametrize(
    ("path", "code"),
    [("server.js", HOOK), ("server.js", SWITCH), ("app/api/stripe-webhook/route.js", NEXT)],
)
def test_the_missing_signature_is_what_breaksec_is_sure_about(path, code):
    sure = {threat for threat, label in scan(path, code) if label is not Label.MANUAL_CHECK}
    assert sure == {"t06"}


END = "  res.end()"


@pytest.mark.parametrize(
    "code",
    [
        HOOK + CLOSE,
        START + CLOSE.replace(END, '  // event.type === "invoice.paid"\n  res.end()'),
        START + CLOSE.replace(END, '  log("event.type", "invoice.date");\n  res.end()'),
        # The ninth review: a text about payments switched the rule off.
        START + CLOSE.replace(END, 'log("event.type===\\"invoice.paid\\"");\n res.end()'),
        START + CLOSE.replace(END, 'if (event.type === "invoice.paid") a();\n res.end()'),
        START + CLOSE.replace("app.post", "app.patch").replace(
            END, '  if (req.body.type === "invoice.paid") log(1);\n  res.end()'
        ),
    ],
)  # fmt: skip
def test_other_code_still_has_to_ask_whose_order_it_is(code):
    assert "t02" in {threat for threat, _ in scan("server.js", code)}
