import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { db } from "../db/client";
import { users } from "../db/schema";
import { type Env, signedIn } from "../lib/session";

const WELCOME_SPROUTS = 25;

export const me = new Hono<Env>();
me.use(signedIn);

me.get("/", async (c) => {
  const user = await db.query.users.findFirst({
    where: eq(users.id, c.get("userId")),
    columns: { passwordHash: false },
  });
  return c.json(user);
});

me.patch("/", async (c) => {
  const changes = await c.req.json();
  await db.update(users).set(changes).where(eq(users.id, c.get("userId")));
  return c.json({ ok: true });
});

me.post("/welcome-gift", async (c) => {
  const userId = c.get("userId");
  const user = await db.query.users.findFirst({ where: eq(users.id, userId) });
  if (!user) return c.json({ error: "Not found" }, 404);
  if (user.welcomeGiftTaken) return c.json({ error: "You already opened your welcome gift" }, 409);

  const sprouts = user.sprouts + WELCOME_SPROUTS;
  await db.update(users).set({ sprouts, welcomeGiftTaken: true }).where(eq(users.id, userId));
  return c.json({ sprouts });
});
