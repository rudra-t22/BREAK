import { hash, verify } from "@node-rs/argon2";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { db } from "../db/client";
import { users } from "../db/schema";
import { issueToken } from "../lib/session";

export const auth = new Hono();

auth.post("/signup", async (c) => {
  const { email, password, displayName } = await c.req.json();
  if (typeof email !== "string" || typeof password !== "string" || password.length < 10 || !displayName) {
    return c.json({ error: "Email, name and a password of 10+ characters are required" }, 400);
  }
  const [user] = await db
    .insert(users)
    .values({ email: email.toLowerCase(), displayName: String(displayName), passwordHash: await hash(password) })
    .onConflictDoNothing()
    .returning({ id: users.id });
  if (!user) return c.json({ error: "Email already in use" }, 409);
  return c.json({ token: await issueToken(user.id) }, 201);
});

auth.post("/signin", async (c) => {
  const { email, password } = await c.req.json();
  const user = await db.query.users.findFirst({ where: eq(users.email, String(email).toLowerCase()) });
  if (!user || !(await verify(user.passwordHash, String(password)))) {
    return c.json({ error: "Wrong email or password" }, 401);
  }
  return c.json({ token: await issueToken(user.id) });
});
