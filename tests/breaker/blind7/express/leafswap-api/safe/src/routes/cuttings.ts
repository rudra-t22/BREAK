import { mkdir, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { and, desc, eq } from "drizzle-orm";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { db } from "../db/client";
import { cuttings as table } from "../db/schema";
import { type Env, signedIn } from "../lib/session";

const MAX_PHOTO_BYTES = 4 * 1024 * 1024;

// The extension comes from the first bytes, never from the name the browser sent
function imageExtension(bytes: Buffer): string | null {
  if (bytes.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return ".jpg";
  if (bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return ".png";
  return null;
}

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
  const [row] = await db
    .update(table)
    .set({ species, notes })
    .where(and(eq(table.id, id), eq(table.ownerId, c.get("userId"))))
    .returning();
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

cuttings.post("/:id/photo", signedIn, bodyLimit({ maxSize: MAX_PHOTO_BYTES }), async (c) => {
  const id = Number(c.req.param("id"));
  const mine = await db.query.cuttings.findFirst({
    where: and(eq(table.id, id), eq(table.ownerId, c.get("userId"))),
  });
  if (!mine) return c.json({ error: "Not found" }, 404);

  const form = await c.req.parseBody();
  const photo = form["photo"];
  if (!(photo instanceof File)) return c.json({ error: "Attach a photo" }, 400);

  const bytes = Buffer.from(await photo.arrayBuffer());
  const extension = imageExtension(bytes);
  if (!extension) return c.json({ error: "Only JPG and PNG photos" }, 415);

  await mkdir("uploads", { recursive: true });
  const name = `${randomUUID()}${extension}`;
  await writeFile(path.join("uploads", name), bytes);
  await db.update(table).set({ photoPath: `/uploads/${name}` }).where(eq(table.id, mine.id));
  return c.json({ photo: `/uploads/${name}` });
});
