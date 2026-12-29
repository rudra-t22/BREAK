import { writeFile } from "node:fs/promises";
import { extname } from "node:path";
import { Hono } from "hono";

const app = new Hono();

app.post("/avatar", async (c) => {
  const body = await c.req.parseBody();
  const avatar = body["avatar"] as File;
  await writeFile(`public/${crypto.randomUUID()}${extname(avatar.name)}`, Buffer.from(await avatar.arrayBuffer()));
  return c.json({ ok: true });
});

app.post("/song", async (c) => {
  const { song } = await c.req.parseBody();
  if (!(song instanceof File)) return c.text("No file", 400);
  await c.env.BUCKET.put(`songs/${song.name}`, song);
  await supabase.storage.from("songs").upload(song.name, song);
  return c.json({ ok: true });
});

export default app;
