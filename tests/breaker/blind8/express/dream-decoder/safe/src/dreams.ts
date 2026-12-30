import { Hono } from "hono";
import { isMood, readDream } from "./reader";
import { sleeperOnly } from "./session";
import type { AppEnv, Dream } from "./types";

export const dreams = new Hono<AppEnv>();
dreams.use(sleeperOnly);

dreams.get("/", async (c) => {
  const { results } = await c.env.DB.prepare("SELECT * FROM dreams WHERE sleeper_id = ?")
    .bind(c.get("sleeper").id)
    .all<Dream>();
  return c.json(results);
});

dreams.post("/", async (c) => {
  const { body, mood } = await c.req.json();
  if (typeof body !== "string" || body.length < 10 || body.length > 3000) {
    return c.json({ error: "Tell us a little more (10 to 3000 characters)" }, 400);
  }
  if (!isMood(mood)) return c.json({ error: "Unknown mood" }, 400);
  const me = c.get("sleeper");
  const spent = await c.env.DB.prepare(
    "UPDATE sleepers SET readings_left = readings_left - 1 WHERE id = ? AND readings_left > 0"
  )
    .bind(me.id)
    .run();
  if (!spent.meta.changes) return c.json({ error: "No readings left" }, 402);

  const id = crypto.randomUUID();
  const reading = await readDream(c.env, body, mood);
  await c.env.DB.prepare("INSERT INTO dreams (id, sleeper_id, body, reading) VALUES (?, ?, ?, ?)")
    .bind(id, me.id, body, reading)
    .run();
  return c.json({ id, reading }, 201);
});

dreams.post("/:id/share", async (c) => {
  const done = await c.env.DB.prepare("UPDATE dreams SET shared = 1 WHERE id = ? AND sleeper_id = ?")
    .bind(c.req.param("id"), c.get("sleeper").id)
    .run();
  if (!done.meta.changes) return c.json({ error: "No such dream" }, 404);
  return c.json({ link: `/d/${c.req.param("id")}` });
});

dreams.post("/star-code", async (c) => {
  const { code } = await c.req.json();
  const me = c.get("sleeper");
  const star = await c.env.DB.prepare(
    "UPDATE star_codes SET redeemed_by = ? WHERE code = ? AND redeemed_by IS NULL RETURNING readings"
  )
    .bind(me.id, String(code))
    .first<{ readings: number }>();
  if (!star) return c.json({ error: "That code has faded" }, 400);
  await c.env.DB.prepare("UPDATE sleepers SET readings_left = readings_left + ? WHERE id = ?")
    .bind(star.readings, me.id)
    .run();
  return c.json({ added: star.readings });
});
