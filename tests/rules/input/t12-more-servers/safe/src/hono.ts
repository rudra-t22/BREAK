import { writeFile } from "node:fs/promises";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";

const app = new Hono();
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47]);

app.post("/avatar", async (c) => {
  const body = await c.req.parseBody();
  const avatar = body["avatar"] as File;
  if (avatar.size > 2_000_000) return c.text("Too big", 413);
  const bytes = Buffer.from(await avatar.arrayBuffer());
  if (!bytes.subarray(0, 4).equals(PNG)) return c.text("Only PNG", 415);
  await writeFile(`public/${crypto.randomUUID()}.png`, bytes);
  return c.json({ ok: true });
});

app.post("/song", async (c) => {
  const { song, title } = await c.req.parseBody();
  if (!(song instanceof File)) return c.text("No file", 400);
  if (song.type !== "audio/mpeg" || song.size > 9_000_000) return c.text("Only small MP3s", 400);
  await supabase.storage.from("songs").upload(`${crypto.randomUUID()}.mp3`, song);
  return c.json({ ok: true, title });
});

app.post("/banner", bodyLimit({ maxSize: 1_000_000 }), async (c) => {
  const { banner } = await c.req.parseBody();
  const file = banner as File;
  const bytes = Buffer.from(await file.arrayBuffer());
  if (!bytes.subarray(0, 4).equals(PNG)) return c.text("Only PNG", 415);
  await writeFile("public/banner.png", bytes);
  return c.json({ ok: true });
});

export default app;
