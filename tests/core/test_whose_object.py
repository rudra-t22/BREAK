# ruff: noqa: S608
"""Threat 2 asks a person to check whose object it is, and never says that it is a mistake.

Code can ask it in many words that BREAK doesn't know. It once tried to understand them, and the
ninth review showed real mistakes that it then kept quiet about. So all of these are reported: good
code in unusual words, and the same code with one change that makes it a mistake.
"""

import json
import time
from pathlib import Path

import cases
import pytest

from breaksec.checks.auth import t02_object_owner
from breaksec.models import Label, Repo

EXPRESS = """
import express from "express";
import { Sketch, Login, Maker } from "./models";
const app = express();
app.use(async (req, res, next) => {
  const login = await Login.findOne({ token: req.cookies.sid });
  if (!login) return res.status(401).end();
  req.maker = await Maker.findById(login.maker);
  next();
});
"""
FASTIFY = """
import Fastify from "fastify";
import { pool } from "./pool";
const app = Fastify();
app.addHook("preHandler", async (req, reply) => {
  const { rows } = await pool.query("select maker_id as id from sessions where token = $1", [req.cookies.sid]);
  if (!rows[0]) return reply.code(401).send();
  req.maker = rows[0];
});
"""  # noqa: E501
HONO = """
import { Hono } from "hono";
import { verify } from "hono/jwt";
import { getCookie } from "hono/cookie";
import { db } from "./db";
const withUser = async (c, next) => {
  const claims = await verify(getCookie(c, "sid"), c.env.JWT_SECRET);
  c.set("userId", claims.sub);
  await next();
};
const app = new Hono();
"""
NEXT = """
import { auth } from "@/auth";
import { notFound, redirect } from "next/navigation";
import { prisma } from "@/lib/prisma";
async function currentPerson() {
  const { userId } = await auth();
  if (!userId) redirect("/login");
  return { id: userId };
}
"""
ACTIONS = '"use server";' + NEXT
START = """
import { createServerFn, createMiddleware } from "@tanstack/react-start";
import { supabaseAdmin } from "./client.server";
const needLogin = createMiddleware({ type: "function" }).server(async ({ next }) => {
  const { data, error } = await supabaseAdmin.auth.getUser(token());
  if (error || !data.user) throw new Error("Unauthorized");
  return next({ context: { userId: data.user.id } });
});
export const getStay = createServerFn({ method: "GET" })
  .middleware([needLogin])
  .inputValidator(z.object({ stayId: z.string() }))
  .handler(async ({ data, context }) => {
"""
ONE_SKETCH = 'app.get("/sketches/:id", async (req, res) => {\n'
ONE_PIN = 'app.get("/pins/:id", async (req, reply) => {\n'
FIND_SKETCH = "  const sketch = await Sketch.findById(req.params.id);\n"
FIND_PIN = (
    '  const { rows } = await pool.query("select * from pins where id = $1", [req.params.id]);\n'
)

# name: (package, file, good code, what to replace, by what)
PAIRS = {
    "match() with a column of their own": (
        "hono", "server/cards.ts",
        HONO + 'app.delete("/cards/:id", withUser, async (c) => {\n'
        '  await db.from("cards").delete()'
        '.match({ id: c.req.param("id"), receiver: c.get("userId") });\n'
        "  return c.body(null);\n});\n",
        [('receiver: c.get("userId")', 'receiver: c.req.query("receiver")'),
         ('receiver: c.get("userId")', 'color: "red" /* receiver: c.get("userId") */'),
         ("});\n  return", '});\n  console.log(c.get("userId"));\n  return', "receiver: c.get",
          "sender: c.req.query")],
    ),
    "the first row is compared": (
        "fastify", "server/pins.js",
        FASTIFY + ONE_PIN + FIND_PIN
        + "  if (!rows[0] || rows[0].maker_id !== req.maker.id) return reply.code(404).send();\n"
        "  return rows[0];\n});\n",
        [("rows[0].maker_id !== req.maker.id", 'rows[0].state !== "open"'),
         ("rows[0].maker_id !== req.maker.id", "rows[0].maker_id !== req.query.maker"),
         ("!rows[0] || rows[0].maker_id", "!rows[0] && rows[0].maker_id"),
         ("  if (!rows[0] ||", "  reply.send(rows[0]);\n  if (!rows[0] ||"),
         ("  if (!rows[0] ||", "  if (STRICT) if (!rows[0] ||"),
         ("return reply.code(404).send();", "req.log.warn(1);")],
    ),
    "a second name for the row": (
        "fastify", "server/pins.js",
        FASTIFY + ONE_PIN + FIND_PIN + "  const pin = rows[0];\n  const me = req.maker.id;\n"
        "  if (pin?.maker_id !== me) throw app.httpErrors.notFound();\n  return pin;\n});\n",
        [("const me = req.maker.id", "const me = req.query.id"),
         ("pin?.maker_id !== me", "req.maker.id !== me")],
    ),
    "equals() of Mongoose": (
        "express", "server/sketches.js",
        EXPRESS + ONE_SKETCH + FIND_SKETCH
        + "  if (!sketch || !sketch.maker.equals(req.maker._id)) return res.status(404).end();\n"
        "  res.json(sketch);\n});\n",
        [("sketch.maker.equals(req.maker._id)", "sketch.maker.equals(req.body.maker)"),
         ("!sketch.maker.equals", "sketch.maker.equals"),
         ("return res.status(404).end();", "console.warn(sketch);")],
    ),
    "the context of a server function": (
        "@tanstack/react-start", "src/lib/stays.functions.ts",
        START + '    const { data: stay } = await supabaseAdmin.from("stays").select("*")'
        '.eq("id", data.stayId).single();\n'
        "    if (!stay || stay.guest !== context.userId) return null;\n    return stay;\n  });\n",
        [("stay.guest !== context.userId", "!context.userId"),
         ("stay.guest !== context.userId", "stay.guest !== data.guest")],
    ),
    "a helper that throws": (
        "next", "app/bookings/actions.ts",
        ACTIONS + "async function needMine(bookingId) {\n  const person = await currentPerson();\n"
        "  const found = await prisma.booking.findUnique({ where: { id: bookingId } });\n"
        '  if (!found || found.guest !== person.id) throw new Error("Not found");\n}\n'
        "export async function cancel(bookingId) {\n  await needMine(bookingId);\n"
        '  await prisma.booking.update({ where: { id: bookingId }, data: { state: "off" } });\n}\n',
        [('throw new Error("Not found")', "return false"),
         ("  await needMine(bookingId);\n", "  // await needMine(bookingId);\n"),
         ("cancel(bookingId) {\n  await needMine(bookingId)",
          "cancel(bookingId, other) {\n  await needMine(other)"),
         ("  await needMine(bookingId);\n", "  if (STRICT) await needMine(bookingId);\n")],
    ),
    "the row was found as their own": (
        "express", "server/sketches.js",
        EXPRESS + 'app.post("/sketches/:id/photo", async (req, res) => {\n'
        "  const mine = await Sketch.findOne({ _id: req.params.id, maker: req.maker._id });\n"
        "  if (!mine) return res.status(404).end();\n"
        "  await Sketch.updateOne({ _id: req.params.id }, { $set: { photo: 1 } });\n"
        "  res.end();\n});\n",
        [("  if (!mine) return res.status(404).end();\n", ""),
         ("if (!mine)", "if (!req.params.id)"),
         ("maker: req.maker._id", "maker: { $ne: req.maker._id }")],
    ),
    "the id of their own row": (
        "express", "server/sketches.js",
        EXPRESS + 'app.post("/sketches/:id/photo", async (req, res) => {\n'
        "  const mine = await Sketch.findOne({ _id: req.params.id, maker: req.maker._id });\n"
        "  if (!mine) return res.status(404).end();\n"
        "  await Drawing.updateOne({ _id: mine.id }, { $set: { photo: req.body.photo } });\n"
        "  res.end();\n});\n",
        [("maker: req.maker._id", "color: 1"),
         ("maker: req.maker._id", "maker: req.body.maker"),
         ("_id: mine.id", "_id: req.body.id")],
    ),
    "the owner has published it": (
        "next", "app/api/stories/[id]/route.ts",
        NEXT + "export async function GET(_, { params }) {\n  const { id } = await params;\n"
        "  return Response.json(await prisma.story.findFirst({ where: { id, published: true } }));"
        "\n}\n",
        [("published: true", "published: false"),
         ("{ id, published: true }", "{ OR: [{ id }, { published: true }] }"),
         ("published: true }", "title: { not: 'published: true' } }")],
    ),
    "shared = 1 in SQL": (
        "hono", "src/shared.ts",
        HONO + 'app.get("/d/:id", async (c) => {\n  const dream = await c.env.DB.prepare('
        '"SELECT body FROM dreams WHERE id = ? AND shared = 1").bind(c.req.param("id")).first();\n'
        "  return c.json(dream);\n});\n",
        [("shared = 1", "shared = 0"), ("AND shared", "OR shared"),
         ("SELECT body FROM dreams WHERE id = ? AND shared = 1",
          "SELECT body, shared = 1 FROM dreams WHERE id = ?")],
    ),
}  # fmt: skip


def scan(package, path, code):
    manifest = json.dumps({"dependencies": {package: "1.0.0", "@prisma/client": "6.1.0"}})
    repo = Repo(Path(), {"package.json": manifest, path: code})
    found = cases.scan_cases([cases.Case(Path("x"), {"safe": repo}, {})])[Path("x"), "safe"]
    return [f for f in found if f.rule_id.startswith("breaksec.t02")]


def changed(name):
    package, path, code, changes = PAIRS[name]
    for change in changes:
        text = code
        for old, new in zip(change[::2], change[1::2], strict=True):
            assert old in text
            text = text.replace(old, new, 1)
        yield package, path, text


TWINS = [(name, number) for name in PAIRS for number in range(len(PAIRS[name][3]))]


@pytest.mark.parametrize("name", PAIRS)
def test_a_check_in_other_words_is_a_question(name):
    found = scan(*PAIRS[name][:3])
    assert found and all(f.label is Label.MANUAL_CHECK for f in found)


@pytest.mark.parametrize(("name", "number"), TWINS)
def test_the_twin_is_reported(name, number):
    assert scan(*list(changed(name))[number])


NEED_MINE = """async function needProject(projectId) {
  const person = await currentPerson();
  const found = await prisma.project.findUnique({ where: { id: projectId } });
  if (!found || found.guest !== person.id) throw new Error("no");
}
"""


@pytest.mark.parametrize(
    "body",
    [
        "  try { await needProject(id); } catch (e) { console.log(e); }\n"
        "  await prisma.project.delete({ where: { id } });\n",
        "  await needProject(id);\n  await prisma.note.delete({ where: { id } });\n",
        "  return prisma.patient.findFirst({ where: { id, listed: true },"
        " include: { records: true } });\n",
    ],
)
def test_the_examples_of_the_ninth_review(body):
    code = ACTIONS + NEED_MINE + "export async function act(id) {\n" + body + "}\n"
    assert scan("next", "app/notes/actions.ts", code)


HOSTILE = {
    "many reads": "  const a = await Sketch.findOne({ _id: req.params.id });\n" * 1_500,
    "many checks": "  const a = await Sketch.findOne({ _id: req.params.id });\n"
    + "  if (!a || a.maker !== req.maker.id) return;\n" * 1_500,
    "many helpers": "  await needMine(req.params.id);\n" * 2_000
    + "  await Sketch.updateOne({ _id: req.params.id }, { $set: { a: 1 } });\n" * 300,
    "many names": "  const a = rows[0];\n" * 3_000
    + "  const { rows } = await Sketch.findOne({ _id: req.params.id });\n" * 300,
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_code_is_quick(name):
    code = EXPRESS + ONE_SKETCH + HOSTILE[name] + "});\n"
    repo = Repo(Path(), {"package.json": '{"dependencies": {"express": "4"}}', "a.js": code})
    start = time.process_time()
    t02_object_owner.check(repo)
    assert time.process_time() - start < 5
