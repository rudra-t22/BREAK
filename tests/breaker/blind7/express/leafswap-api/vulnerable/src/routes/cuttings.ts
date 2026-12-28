import { mkdir, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { and, desc, eq } from "drizzle-orm";
import { Hono } from "hono";
import { db } from "../db/client";
import { cuttings as table } from "../db/schema";
import { type Env, signedIn } from "../lib/session";

export const cuttings = new Hono<Env>();

// Public feed, no account needed
cuttings.get("/", async (c) => {
  const rows = await db.select().from(table).where(eq(table.hidden, false)).orderBy(desc(table.createdAt)).limit(50);
  return c.json(rows);
});

cuttings.post("/", signedIn, async (c) => {
  const { species, notes } = await c.req.json();
  if (!species) return c.json({ error: "Which plant is it?" }, 400);
  const [row] = await db
    .insert(table)
    .values({ ownerId: c.get("userId"), species: String(species), notes: notes ? String(notes) : null })
    .returning();
  return c.json(row, 201);
});

cuttings.patch("/:id", signedIn, async (c) => {
  const id = Number(c.req.param("id"));
  const { species, notes } = await c.req.json();
  const [row] = await db.update(table).set({ species, notes }).where(eq(table.id, id)).returning();
  return row ? c.json(row) : c.json({ error: "Not found" }, 404);
});

cuttings.delete("/:id", signedIn, async (c) => {
  const id = Number(c.req.param("id"));
  const gone = await db
    .delete(table)
    .where(and(eq(table.id, id), eq(table.ownerId, c.get("userId"))))
    .returning({ id: table.id });
  return gone.length ? c.body(null, 204) : c.json({ error: "Not found" }, 404);
});

cuttings.post("/:id/photo", signedIn, async (c) => {
  const id = Number(c.req.param("id"));
  const mine = await db.query.cuttings.findFirst({
    where: and(eq(table.id, id), eq(table.ownerId, c.get("userId"))),
  });
  if (!mine) return c.json({ error: "Not found" }, 404);

  const form = await c.req.parseBody();
  const photo = form["photo"];
  if (!(photo instanceof File)) return c.json({ error: "Attach a photo" }, 400);

  await mkdir("uploads", { recursive: true });
  const name = `${randomUUID()}${path.extname(photo.name)}`;
  await writeFile(path.join("uploads", name), Buffer.from(await photo.arrayBuffer()));
  await db.update(table).set({ photoPath: `/uploads/${name}` }).where(eq(table.id, mine.id));
  return c.json({ photo: `/uploads/${name}` });
});
