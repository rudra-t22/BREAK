import { and, eq, sql } from "drizzle-orm";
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
  const { displayName, city, bio } = await c.req.json();
  if (!displayName) return c.json({ error: "Name can't be empty" }, 400);
  await db
    .update(users)
    .set({ displayName: String(displayName), city: String(city ?? ""), bio: String(bio ?? "") })
    .where(eq(users.id, c.get("userId")));
  return c.json({ ok: true });
});

me.post("/welcome-gift", async (c) => {
  const userId = c.get("userId");
  const [row] = await db
    .update(users)
    .set({ sprouts: sql`${users.sprouts} + ${WELCOME_SPROUTS}`, welcomeGiftTaken: true })
    .where(and(eq(users.id, userId), eq(users.welcomeGiftTaken, false)))
    .returning({ sprouts: users.sprouts });
  if (!row) return c.json({ error: "You already opened your welcome gift" }, 409);
  return c.json(row);
});
