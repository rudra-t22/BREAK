import { Hono } from "hono";
import { jwt } from "hono/jwt";
import { and, eq } from "drizzle-orm";
import { db } from "./db";
import { notes, users } from "./schema";
import { admin } from "./admin";

type Variables = { jwtPayload: { sub: string; role: string } };

const app = new Hono<{ Variables: Variables }>().basePath("/api");

app.use("*", jwt({ secret: process.env.JWT_SECRET! }));

app.route("/admin", admin);

app.get("/notes/:id", async (c) => {
  const id = c.req.param("id");
  const userId = c.get("jwtPayload").sub;
  const [note] = await db
    .select()
    .from(notes)
    .where(and(eq(notes.id, id), eq(notes.userId, userId)));
  return c.json(note);
});

app.put("/profile", async (c) => {
  const { name } = await c.req.json();
  await db.update(users).set({ name }).where(eq(users.id, c.get("jwtPayload").sub));
  return c.json({ ok: true });
});

export default app;
