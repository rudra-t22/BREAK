import { Hono } from "hono";
import { html, raw } from "hono/html";
import { dreams } from "./dreams";
import { hashPassword, randomHex, startSession } from "./session";
import type { AppEnv, Dream } from "./types";

const app = new Hono<AppEnv>();

app.get("/", (c) => c.html(<h1>Dream Decoder: write it down before breakfast</h1>));

app.post("/join", async (c) => {
  const { nickname, password } = await c.req.json();
  if (typeof nickname !== "string" || !/^[\w-]{3,20}$/.test(nickname)) return c.json({ error: "Bad nickname" }, 400);
  if (typeof password !== "string" || password.length < 10) return c.json({ error: "Password too short" }, 400);
  const id = crypto.randomUUID();
  const salt = randomHex(16);
  try {
    await c.env.DB.prepare("INSERT INTO sleepers (id, nickname, pass_salt, pass_hash) VALUES (?, ?, ?, ?)")
      .bind(id, nickname, salt, await hashPassword(password, salt))
      .run();
  } catch {
    return c.json({ error: "Nickname is taken" }, 409);
  }
  await startSession(c, id);
  return c.json({ id }, 201);
});

app.post("/login", async (c) => {
  const { nickname, password } = await c.req.json();
  const row = await c.env.DB.prepare("SELECT id, pass_salt, pass_hash FROM sleepers WHERE nickname = ?")
    .bind(String(nickname))
    .first<{ id: string; pass_salt: string; pass_hash: string }>();
  if (!row || (await hashPassword(String(password), row.pass_salt)) !== row.pass_hash) {
    return c.json({ error: "Wrong nickname or password" }, 401);
  }
  await startSession(c, row.id);
  return c.json({ ok: true });
});

app.route("/dreams", dreams);

// Public page for a dream that its owner has shared
app.get("/d/:id", async (c) => {
  const dream = await c.env.DB.prepare("SELECT body, reading FROM dreams WHERE id = ? AND shared = 1")
    .bind(c.req.param("id"))
    .first<Pick<Dream, "body" | "reading">>();
  if (!dream) return c.notFound();
  const paragraphs = dream.body.split("\n").map((line) => `<p>${line}</p>`).join("");
  return c.html(html`<!doctype html>
    <title>A shared dream</title>
    <section>${raw(paragraphs)}</section>
    <blockquote>${dream.reading}</blockquote>`);
});

export default app;
