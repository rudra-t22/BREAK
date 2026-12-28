import { Hono } from "hono";
import { jwt } from "hono/jwt";
import { and, eq } from "drizzle-orm";
import { db } from "./db";
import { notes, users } from "./schema";

type Variables = { jwtPayload: { sub: string; role: string } };

const app = new Hono<{ Variables: Variables }>().basePath("/api");

app.use("*", jwt({ secret: process.env.JWT_SECRET! }));

app.get("/admin/users", async (c) => {
  return c.json(await db.select().from(users));
});

app.get("/notes/:id", async (c) => {
  const id = c.req.param("id");
  const [note] = await db.select().from(notes).where(eq(notes.id, id));
  return c.json(note);
});

app.put("/profile", async (c) => {
  const body = await c.req.json();
  await db.update(users).set(body).where(eq(users.id, c.get("jwtPayload").sub));
  return c.json({ ok: true });
});

export default app;
