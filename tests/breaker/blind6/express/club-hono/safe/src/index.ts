import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { getSignedCookie, setSignedCookie } from "hono/cookie";
import { createMiddleware } from "hono/factory";
import { randomInt } from "node:crypto";
import Anthropic from "@anthropic-ai/sdk";
import { PrismaClient } from "@prisma/client";
import { sendCode } from "./mail";

const prisma = new PrismaClient();
const anthropic = new Anthropic();
const app = new Hono<{ Variables: { userId: number } }>();
const COOKIE_SECRET = process.env.COOKIE_SECRET!;

const requireUser = createMiddleware(async (c, next) => {
  const id = await getSignedCookie(c, COOKIE_SECRET, "uid");
  if (!id) return c.json({ error: "Sign in first" }, 401);
  c.set("userId", Number(id));
  await next();
});

const requireAdmin = createMiddleware(async (c, next) => {
  const user = await prisma.user.findUnique({ where: { id: c.get("userId") } });
  if (user?.role !== "admin") return c.json({ error: "Forbidden" }, 403);
  await next();
});

app.post("/auth/request-code", async (c) => {
  const { email } = await c.req.json();
  const code = String(randomInt(0, 100_000_000)).padStart(8, "0");
  await prisma.loginCode.upsert({
    where: { email },
    create: { email, code, attempts: 0, expiresAt: new Date(Date.now() + 600_000) },
    update: { code, attempts: 0, expiresAt: new Date(Date.now() + 600_000) },
  });
  await sendCode(email, code);
  return c.json({ ok: true });
});

app.post("/auth/verify", async (c) => {
  const { email, code } = await c.req.json();
  const row = await prisma.loginCode.update({ where: { email }, data: { attempts: { increment: 1 } } });
  if (row.attempts > 5 || row.expiresAt < new Date() || row.code !== code) {
    return c.json({ error: "Invalid code" }, 401);
  }
  await prisma.loginCode.delete({ where: { email } });
  const user = await prisma.user.upsert({ where: { email }, create: { email }, update: {} });
  await setSignedCookie(c, "uid", String(user.id), COOKIE_SECRET, { httpOnly: true, sameSite: "Lax" });
  return c.json({ ok: true });
});

app.patch("/me", requireUser, async (c) => {
  const body = await c.req.json();
  const user = await prisma.user.update({
    where: { id: c.get("userId") },
    data: { name: body.name, favoriteGenre: body.favoriteGenre },
  });
  return c.json(user);
});

app.get("/books", async (c) => c.json(await prisma.book.findMany()));

app.post("/books/:id/discuss", requireUser, async (c) => {
  const { question, nickname } = await c.req.json();
  const book = await prisma.book.findUnique({ where: { id: Number(c.req.param("id")) } });
  if (!book) return c.json({ error: "Not found" }, 404);
  const message = await anthropic.messages.create({
    model: "claude-3-5-haiku-latest",
    max_tokens: 500,
    system: "You lead a book club discussion. The book and the reader's nickname are given in the message.",
    messages: [{ role: "user", content: `Book: ${book.title}\nNickname: ${nickname}\n\n${question}` }],
  });
  return c.json({ reply: message.content });
});

app.post("/admin/books", requireUser, requireAdmin, async (c) => {
  const { title, author } = await c.req.json();
  const book = await prisma.book.create({ data: { title, author } });
  return c.json(book, 201);
});

app.delete("/admin/members/:id", requireUser, requireAdmin, async (c) => {
  await prisma.user.delete({ where: { id: Number(c.req.param("id")) } });
  return c.body(null, 204);
});

serve({ fetch: app.fetch, port: 3000 });
