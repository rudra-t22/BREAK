import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { db } from "../db/client";
import { cuttings, users } from "../db/schema";
import { type Env, signedIn } from "../lib/session";

export const moderation = new Hono<Env>();

moderation.use(signedIn, async (c, next) => {
  const user = await db.query.users.findFirst({ where: eq(users.id, c.get("userId")) });
  if (user?.role !== "moderator") return c.json({ error: "Moderators only" }, 403);
  await next();
});

moderation.post("/cuttings/:id/hide", async (c) => {
  await db.update(cuttings).set({ hidden: true }).where(eq(cuttings.id, Number(c.req.param("id"))));
  return c.json({ ok: true });
});
