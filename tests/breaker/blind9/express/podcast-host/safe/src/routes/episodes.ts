import { mkdir, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { hostRequired, type HostEnv } from "../lib/auth";
import { sql } from "../lib/sql";
import { transcribe } from "../lib/transcribe";

export const episodes = new Hono<HostEnv>();

const AUDIO_TYPES: Record<string, string> = { "audio/mpeg": "mp3", "audio/mp4": "m4a", "audio/ogg": "ogg" };
const MAX_AUDIO = 25 * 1024 * 1024;

episodes.get("/", async (c) => {
  const rows = await sql`select id, title, summary, featured from episodes order by published_at desc limit 40`;
  return c.json(rows);
});

episodes.post("/", hostRequired, async (c) => {
  const { title, summary } = await c.req.json();
  if (!title) return c.json({ error: "title required" }, 400);
  const [episode] = await sql`
    insert into episodes (host_id, title, summary)
    values (${c.get("hostId")}, ${String(title).slice(0, 120)}, ${String(summary ?? "").slice(0, 2000)})
    returning *`;
  return c.json(episode, 201);
});

episodes.post("/:id/audio", hostRequired, bodyLimit({ maxSize: MAX_AUDIO }), async (c) => {
  const id = c.req.param("id");
  const [own] = await sql`select id from episodes where id = ${id} and host_id = ${c.get("hostId")}`;
  if (!own) return c.json({ error: "not found" }, 404);

  const form = await c.req.parseBody();
  const file = form["audio"];
  if (!(file instanceof File)) return c.json({ error: "attach a file" }, 400);

  const ext = AUDIO_TYPES[file.type];
  if (!ext || file.size > MAX_AUDIO) return c.json({ error: "mp3, m4a or ogg up to 25 MB" }, 415);
  const stored = `${randomUUID()}.${ext}`;
  await mkdir("media", { recursive: true });
  await writeFile(`media/${stored}`, Buffer.from(await file.arrayBuffer()));

  const transcript = await transcribe(file, stored);
  await sql`update episodes set audio_file = ${stored}, transcript = ${transcript} where id = ${id}`;
  return c.json({ file: stored });
});

episodes.put("/:id", hostRequired, async (c) => {
  const { title, summary } = await c.req.json();
  const [updated] = await sql`
    update episodes set title = ${String(title).slice(0, 120)}, summary = ${String(summary ?? "").slice(0, 2000)}
    where id = ${c.req.param("id")} and host_id = ${c.get("hostId")}
    returning *`;
  return updated ? c.json(updated) : c.json({ error: "not found" }, 404);
});

episodes.delete("/:id", hostRequired, async (c) => {
  await sql`delete from episodes where id = ${c.req.param("id")} and host_id = ${c.get("hostId")}`;
  return c.body(null, 204);
});

episodes.get("/:id", async (c) => {
  const [episode] = await sql`select id, title, summary, audio_file, transcript from episodes where id = ${c.req.param("id")}`;
  return episode ? c.json(episode) : c.json({ error: "not found" }, 404);
});
