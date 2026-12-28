import { Hono } from "hono";
import { db } from "./db";
import { users } from "./schema";

export const admin = new Hono();

admin.use(async (c, next) => {
  if (c.get("jwtPayload").role !== "admin") {
    return c.json({ error: "Admins only" }, 403);
  }
  await next();
});

admin.get("/users", async (c) => c.json(await db.select().from(users)));
