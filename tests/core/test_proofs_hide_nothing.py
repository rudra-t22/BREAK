"""The ninth review: code that looks checked and isn't. All of it has to stay reported.

Each example is a small mistake in code with an escape function, a check of a list, a price check
or a file check. BREAK may say "please check" about it, but it may never say nothing.
"""

import json
from pathlib import Path

import cases
import pytest

from breaksec.models import Label, Repo

ESC = (
    'function clean(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")'
    '.replace(/>/g, "&gt;"); }\n'
    "const full = (s) => String(s).replace(/[&<>\"']/g, (c) => `&#${c.charCodeAt(0)};`);\n"
)


def page(body: str, before: str = ESC) -> tuple[str, str, str]:
    """(the path, the code, the rule that has to report it)"""
    body = body.replace("\n", "\n  ")
    code = f"{before}export function show(box, item, items) {{\n  {body}\n}}\n"
    return "src/show.js", code, "t11.dom-inner-html"


def own(function: str) -> tuple[str, str, str]:
    return page("const html = `<p>${neat(item.text)}</p>`;\nbox.innerHTML = html;", function + "\n")


HTML = {
    # R9-1: HTML in pieces
    "a link in pieces": page(
        "let html = '<a href=\"';\nhtml += clean(item.url);\nhtml += '\">open</a>';\n"
        "box.innerHTML = html;"
    ),
    "a link in a list": page(
        "box.innerHTML = ['<a href=\"', clean(item.url), '\">open</a>'].join('');"
    ),
    "an attribute with push": page(
        "const rows = [];\nrows.push('<img alt=\"');\nrows.push(clean(item.alt));\n"
        "rows.push('\">');\nbox.innerHTML = rows.join('');"
    ),
    "a script in pieces": page(
        "let html = '<script>go(';\nhtml += clean(item.id);\nhtml += ')</script>';\n"
        "box.innerHTML = html;"
    ),
    # R9-2: what happens after the escaping
    "small markdown": own(
        'function neat(text) {\n  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;")'
        '.replace(/>/g, "&gt;")\n'
        "    .replace(/\\[(.+?)\\]\\((.+?)\\)/g, '<a href=\"$2\">$1</a>');\n}"
    ),
    "links from text": own(
        'const neat = (s) => s.replace(/</g, "&lt;")'
        ".replace(/(https?:\\/\\/\\S+)/g, '<a href=\"$1\">$1</a>');"
    ),
    "marked after it": own(
        'import { marked } from "marked";\n'
        'const neat = (s) => marked.parse(s.replace(/</g, "&lt;"));'
    ),
    "decoded after it": own('const neat = (s) => decodeURIComponent(s.replace(/</g, "&lt;"));'),
    "more text after it": own('const neat = (s) => s.replace(/</g, "&lt;").concat(s.extra);'),
    "turned back after it": own(
        'const neat = (s) => s.replace(/</g, "&lt;").replace(/&lt;b/g, "<b");'
    ),
    # R9-3: the place in the HTML
    "a link after a Tailwind class": page(
        'const html = `<a class="[&>svg]:w-4" href="${clean(item.url)}">x</a>`;\n'
        "box.innerHTML = html;"
    ),
    "code in an attribute": page(
        "const html = `<b onclick=\"(() => remove('${clean(item.id)}'))()\">x</b>`;\n"
        "box.innerHTML = html;"
    ),
    "srcdoc": page(
        'const html = `<iframe srcdoc="<p>${clean(item.text)}</p>"></iframe>`;\n'
        "box.innerHTML = html;"
    ),
    "a URL function in code": page(
        "const html = `<b onclick=\"remove('${encodeURIComponent(item.id)}')\">x</b>`;\n"
        "box.innerHTML = html;"
    ),
    "a URL function between single quotes": page(
        "box.innerHTML = items.map((i) => `<a href='/s?q=${encodeURIComponent(i.q)}'>x</a>`)"
        ".join('');"
    ),
    "a URL function in a script": page(
        "const html = `<script>const q = '${encodeURIComponent(item.q)}'</script>`;\n"
        "box.innerHTML = html;"
    ),
    "single quotes": page(
        "const html = `<p title='${clean(item.name)}'>x</p>`;\nbox.innerHTML = html;"
    ),
    "no quotes": page("box.innerHTML = `<p class=${full(item.kind)}>x</p>`;"),
    "a sanitizer in an attribute": page(
        'const html = `<p title="${wash(item.name)}">x</p>`;\nbox.innerHTML = html;',
        'import wash from "sanitize-html";\n',
    ),
    # R9-11: functions that don't clean
    "early raw return": own(
        'function neat(text) {\n  if (text.startsWith("<p>")) return text;\n'
        '  const d = document.createElement("div");\n  d.textContent = text;\n'
        "  return d.innerHTML;\n}"
    ),
    "the pattern in a string": own(
        'function neat(s) {\n  const a = "d.textContent = s; return d.innerHTML";\n  return s;\n}'
    ),
    "the pattern in a comment": own(
        "function neat(s) {\n  // d.textContent = s; return d.innerHTML\n  return s;\n}"
    ),
    "everything allowed": own(
        'import wash from "sanitize-html";\n'
        "const neat = (s) => wash(s, { allowedTags: false, allowedAttributes: false });"
    ),
    "a size that is a text": page("box.innerHTML = items.map((i) => `<p>${i.size}</p>`).join('');"),
    "a loose pattern": page(
        "const color = /^#[0-9a-f]{3}|#[0-9a-f]{6}$/i.test(item.color) ? item.color : '#000';\n"
        "const html = `<b style='color: ${color}'>x</b>`;\nbox.innerHTML = html;"
    ),
    "quotes are forgotten in the list": page(
        'const html = `<p title="${neat(item.name)}">x</p>`;\nbox.innerHTML = html;',
        'const MAP = { "<": "&lt;", ">": "&gt;", "&": "&amp;" };\n'
        "const neat = (s) => s.replace(/[&<>\"']/g, (c) => MAP[c] || c);\n",
    ),
    "a new value with ||=": page(
        "let label = clean(item.label);\nlabel ||= item.name;\nbox.innerHTML = label;"
    ),
    "many returns": own(
        "function neat(s) {\n"
        + "".join(f"  if (s === '{n}') return '{n}';\n" for n in range(60))
        + "  return s;\n}"
    ),
    # Our own: the wrong value, an answer that nobody uses, too late, in one branch only
    "another value": page("box.innerHTML = `<p>${full(item.a)} ${item.b}</p>`;"),
    "the answer is thrown away": page("full(item.a);\nbox.innerHTML = '<p>' + item.a + '</p>';"),
    "too late": page(
        "let html = item.a;\nbox.innerHTML = '<p>' + html + '</p>';\nhtml = full(html);"
    ),
    "in one branch": page("box.innerHTML = item.rich ? item.a : full(item.a);"),
    "a style element": page("const all = full(item.css);\nbox.style.innerHTML = all;"),
}

STOP = "return Response.json({ error: 'Bad cart' }, { status: 400 });"
TOTAL = "const total = items.reduce((sum, item) => sum + prices[item.id] * item.quantity, 0);"


def order(check: str, total: str = TOTAL) -> tuple[str, str, str]:
    check, total = (text.replace("\n", "\n  ") for text in (check, total))
    code = (
        "export async function POST(request) {\n  const { items, extras, boxes, counts } = "
        f"await request.json();\n  {check}\n  {total}\n  return pay(total);\n}}\n"
    )
    return "app/api/buy/route.js", code, "t05.unchecked-quantity"


LOOP = f"for (const {{ id, quantity }} of items) {{\n if (!id || quantity < 1) {STOP}\n}}"
COUNTED = "const total = ids.reduce((sum, id) => sum + prices[id] * counts[id], 0);"
LISTS = {  # R9-12
    "the loop ends early": order(LOOP.replace("if (!id", 'if (id === "gift") break;\n if (!id')),
    "another item later": order(f"{LOOP}\nitems[0] = extras;"),
    "a list is copied into it": order(f"{LOOP}\nObject.assign(items, extras);"),
    "another list with this name": order(
        LOOP, f"let total = 0;\nfor (const {{ items }} of boxes) {{\n{TOTAL}\n}}"
    ),
    "find() and a zero": order(
        f"const bad = Object.values(counts).find((n) => n < 1);\nif (bad) {STOP}",
        COUNTED,
    ),
    "nobody listens": order("Object.values(counts).some((n) => n < 1);", COUNTED),
    "one good item": order(f"if (!Object.values(counts).some((n) => n > 0)) {STOP}", COUNTED),
    "another list": order(f"if (extras.some((i) => i.quantity < 1)) {STOP}"),
}


def paid(body: str) -> tuple[str, str, str]:
    body = body.replace("\n", "\n  ")
    code = (
        '"use server";\nexport async function buy(input) {\n  const me = await currentUser();\n'
        "  const order = await db.order.findUnique({ where: { id: input.orderId } });\n"
        "  const product = await db.product.findUnique({ where: { id: input.productId } });\n"
        f"  {body}\n"
        "  await db.order.update({ where: { id: input.orderId, userId: me.id }, "
        'data: { status: "paid" } });\n}\n'
    )
    return "app/actions.ts", code, "t06.paid-without-proof"


def take(value: str, more: str = "") -> str:
    return (
        "const taken = await db.user.updateMany({ where: { id: me.id, credits: { gte: "
        f"{value} }} }}, data: {{ credits: {{ decrement: {value} }} }} }});\n{more}"
    )


MONEY = {  # R9-6
    "paid already": paid('if (order.amountPaid > 0) return { error: "already paid" };'),
    "paid amount": paid("if (order.paidAmount) return;"),
    "a discount": paid("if (order.discountAmount > 0) return;"),
    "money back": paid("if (order.refundedAmount !== 0) return;"),
    "only free orders are refused": paid('if (!order.total) throw new Error("no total");'),
    "another thing": paid('if (product.price > 0) throw new Error("not free");'),
    "a price of the browser": paid(
        "const total = order.total - input.discount;\nif (total > 0) throw new Error('pay');"
    ),
    "a cost of the browser": paid(
        "if (me.credits < input.cost) throw new Error('no');\n"
        "const credits = me.credits - input.cost;\n"
        "await db.user.update({ where: { id: me.id }, data: { credits } });"
    ),
    "a cost of the browser is taken": paid(
        take("input.cost", "if (taken.count === 0) throw new Error('no');")
    ),
    "another amount is taken": paid(
        "if (me.credits < order.cost) throw new Error('no');\n" + take("1")
    ),
    "taken only if asked": paid(
        "if (me.credits < order.cost) throw new Error('no');\n"
        "if (input.useCredits) {\n" + take("order.cost") + "}"
    ),
    "points of a game": paid(
        "if (me.points < order.cost) throw new Error('no');\n"
        "await db.user.update({ where: { id: me.id }, data: { points: { decrement: 1 } } });"
    ),
    "a subscription that is active": paid(
        "const sub = await db.subscription.findUnique({ where: { id: input.sub } });\n"
        'if (sub.status !== "active") return;'
    ),
}

BAD = "return Response.json({}, { status: 400 });"


def photos(check: str, loop: str = "files") -> tuple[str, str, str]:
    code = (
        'import { writeFile } from "fs/promises";\nconst OK = ["image/png", "image/jpeg"];\n'
        "export async function POST(request) {\n  const form = await request.formData();\n"
        f'  const files = form.getAll("photos");\n  {check}\n  for (const file of {loop}) {{\n'
        '    await writeFile("public/uploads/" + file.name, '
        "Buffer.from(await file.arrayBuffer()));\n  }\n  return Response.json({});\n}\n"
    )
    return "app/api/photos/route.js", code, "t12.upload-unchecked"


FILES = {  # R9-7
    "one good file": photos(
        f"if (!files.some((f) => OK.includes(f.type) && f.size < 1000000)) {BAD}"
    ),
    "all files have to be bad": photos(
        f"if (files.every((f) => !OK.includes(f.type) || f.size > 1000000)) {BAD}"
    ),
    "only the first file": photos(
        "for (const f of files.slice(0, 1)) {\n"
        f"    if (!OK.includes(f.type) || f.size > 1000000) {BAD}\n  }}"
    ),
    "the first bad file is fine": photos(
        "for (const f of files) {\n    if (f.name === 'x') break;\n"
        f"    if (!OK.includes(f.type) || f.size > 1000000) {BAD}\n  }}"
    ),
    "one type is refused": (
        "app/api/photo/route.js",
        'import { put } from "@vercel/blob";\nexport async function POST(request) {\n'
        '  const type = request.headers.get("content-type");\n'
        f'  if (type === "application/json") {BAD}\n  const body = await request.arrayBuffer();\n'
        f"  if (body.byteLength > 1000000) {BAD}\n"
        '  await put("avatar", body, { access: "public", contentType: type });\n'
        "  return Response.json({});\n}\n",
        "t12.upload-no-type-check",
    ),
}


def python(check: str, name: str = '"static/uploads/" + f.filename') -> tuple[str, str, str]:
    code = (
        "from flask import Flask, abort, request\napp = Flask(__name__)\n"
        'app.config["MAX_CONTENT_LENGTH"] = 5_000_000\nPNG = b"\\x89PNG"\n'
        '@app.post("/logo")\ndef add():\n    f = request.files["logo"]\n    data = f.read()\n'
        f'    other = request.files["file"].read()\n    {check}\n'
        f'    with open({name}, "wb") as out:\n        out.write(data)\n'
    )
    return "app.py", code, "t12.python-unrestricted-upload"


PYTHON = {  # R9-14
    "the visitor's name": python("if not data.startswith(PNG): abort(415)"),
    "types with scripts": python(
        'if not data.startswith((b"GIF8", b"<html", b"<svg")): abort(415)', '"static/x"'
    ),
    "another file": python("if not other.startswith(PNG): abort(415)", '"static/x"'),
    "nobody listens": python("data.startswith(PNG)", '"static/x"'),
}

WRITE = (
    "  const note = await prisma.invoice.update({ where: { id: req.params.id }, "
    "data: { note: req.body.note } });\n"
)


def invoice(more: str) -> tuple[str, str, str]:
    code = (
        'import express from "express";\nimport { prisma } from "./db";\nconst app = express();\n'
        "app.use(express.json());\n"
        f'app.post("/invoices/:id/note", async (req, res) => {{\n{WRITE}{more}  res.end();\n}});\n'
    )
    return "server.js", code, "t02.object-by-request-id"


WEBHOOKS = {  # R9-13
    "the text of an event": invoice("  log('event.type === \"invoice.paid\"');\n"),
    "an event that we send": invoice('  const event = { type: "x" };\n'
                                     '  if (event.type === "invoice.paid") log(note);\n'),
    "a page with paid events": (
        "app/api/invoices/[id]/route.js",
        'import { prisma } from "@/lib/db";\n'
        "export async function GET(request, { params }) {\n  const { id } = await params;\n"
        "  const invoice = await prisma.invoice.findUnique({ where: { id }, "
        "include: { events: true } });\n"
        '  const paid = invoice.events.filter((event) => event.type === "invoice.paid");\n'
        "  return Response.json({ invoice, paid });\n}\n",
        "t02.object-by-request-id",
    ),
}  # fmt: skip

GROUPS = {
    "html": HTML, "lists": LISTS, "money": MONEY, "files": FILES, "python": PYTHON,
    "webhooks": WEBHOOKS,
}  # fmt: skip
EXAMPLES = {f"{group}: {name}": one for group, all_ in GROUPS.items() for name, one in all_.items()}


@pytest.fixture(scope="module")
def found():
    repos = []
    for name, (path, code, _) in EXAMPLES.items():
        uses = {"express": "4.21.2"} if path == "server.js" else {"next": "15.5.0"}
        uses = uses | {"@prisma/client": "6.1.0", "stripe": "17.0.0"}
        files = {} if path.endswith(".py") else {"package.json": json.dumps({"dependencies": uses})}
        repos.append(cases.Case(Path(name), {"safe": Repo(Path(), files | {path: code})}, {}))
    return cases.scan_cases(repos)


@pytest.mark.parametrize("name", EXAMPLES)
def test_it_is_still_reported(name, found):
    rules = [f.rule_id for f in found[Path(name), "safe"]]
    assert f"breaksec.{EXAMPLES[name][2]}" in rules


# What is plainly wrong stays sure, also if there is a cleaning function nearby.
SURE = ["another value", "the answer is thrown away", "the pattern in a comment"]


@pytest.mark.parametrize("name", SURE)
def test_a_value_that_is_shown_as_it_is_stays_sure(name, found):
    labels = [f.label for f in found[Path(f"html: {name}"), "safe"] if ".t11." in f.rule_id]
    assert labels and Label.MANUAL_CHECK not in labels
