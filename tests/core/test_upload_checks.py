"""More ways to check an upload. They are questions; the twins without a check stay mistakes."""

import json
from pathlib import Path

import cases
import pytest

from breaksec.models import Label, Repo

SAVE = "  for (const file of files) await put(file.name, file, { access: 'public' });\n"
START = """import { put } from "@vercel/blob";
const TYPES = ["image/png", "image/jpeg"];
const MAX = 2_000_000;
export async function POST(request) {
"""
FILES = START + '  const files = (await request.formData()).getAll("files");\n'
REFUSE = 'return Response.json({ error: "PNG or JPEG" }, { status: 400 });\n'
END = "  return Response.json({ ok: true });\n}\n"
WRONG_TYPE = "!TYPES.includes(file.type)"

# name: (good code, [(what to replace, by what)])
PAIRS = {
    "some() in the if": (
        FILES + f"  if (files.some((file) => {WRONG_TYPE} || file.size > MAX)) {REFUSE}{SAVE}{END}",
        [(REFUSE, "console.warn(1);\n"),
         (WRONG_TYPE, "!file.type"),
         ("files.some(", "drafts.some("),
         ("  if (files.some", "  // if (files.some")],
    ),
    "every() with a name": (
        FILES + "  const fine = files.every((f) => TYPES.includes(f.type) && f.size <= MAX);\n"
        + f"  if (!fine) {REFUSE}{SAVE}{END}",
        [(f"  if (!fine) {REFUSE}", ""), ("if (!fine)", "if (!files)")],
    ),
    "a loop that refuses, before a loop that saves": (
        FILES + "  for (const file of files) {\n"
        + f"    if ({WRONG_TYPE} || file.size > MAX) {REFUSE}  }}\n{SAVE}{END}",
        [(REFUSE, "continue;\n"), (REFUSE, "break;\n"),
         ("    if (", "    if (file.name === 'x') continue;\n    if (")],
    ),
    "the whole request is the file": (
        START + '  const type = request.headers.get("content-type");\n'
        "  const body = await request.arrayBuffer();\n"
        f"  if (!TYPES.includes(type) || body.byteLength > MAX) {REFUSE}"
        f"  await put('avatar', body, {{ access: 'public' }});\n{END}",
        [('headers.get("content-type")', 'headers.get("accept")'),
         ("!TYPES.includes(type) || ", ""), (REFUSE, "console.warn(1);\n")],
    ),
    "a data URL": (
        START.replace("@vercel/blob", "./x") + '  const { image } = await request.json();\n'
        "  const match = /^data:image\\/(png|jpeg);base64,/.exec(String(image));\n"
        f"  if (!match || String(image).length > MAX) {REFUSE}"
        "  await cloudinary.uploader.upload(image, { folder: 'posts' });\n" + END,
        [("!match || ", ""), (" || String(image).length > MAX", ""),
         ("exec(String(image))", "exec(String(request.url))"), (REFUSE, "console.warn(1);\n")],
    ),
}  # fmt: skip
TWINS = [(name, number) for name in PAIRS for number in range(len(PAIRS[name][1]))]


def scan(code):
    manifest = json.dumps({"dependencies": {"next": "15.5.0"}})
    repo = Repo(Path(), {"package.json": manifest, "app/api/photos/route.js": code})
    found = cases.scan_cases([cases.Case(Path("x"), {"safe": repo}, {})])[Path("x"), "safe"]
    return [f for f in found if f.rule_id.startswith("breaksec.t12")]


@pytest.mark.parametrize("name", PAIRS)
def test_the_check_makes_it_a_question(name):
    [found] = scan(PAIRS[name][0])
    assert found.label is Label.MANUAL_CHECK and "BREAK saw" in found.message


def test_without_a_check_it_is_a_mistake():
    [found] = scan(FILES + SAVE + END)
    assert found.label is Label.DETECT_ONLY
    only_size = f"  if (files.some((file) => file.size > MAX)) {REFUSE}"
    [found] = scan(FILES + only_size + SAVE + END)
    assert found.label is Label.DETECT_ONLY


@pytest.mark.parametrize(("name", "number"), TWINS)
def test_the_twin_is_reported(name, number):
    code, changes = PAIRS[name]
    old, new = changes[number]
    assert old in code
    assert scan(code.replace(old, new, 1))
