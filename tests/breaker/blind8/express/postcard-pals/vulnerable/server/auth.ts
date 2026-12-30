import { createMiddleware } from "hono/factory";
import { HTTPException } from "hono/http-exception";
import { db } from "./clients";

export type Env = { Variables: { userId: string } };

export const withUser = createMiddleware<Env>(async (c, next) => {
  const token = c.req.header("Authorization")?.replace("Bearer ", "") ?? "";
  const { data, error } = await db.auth.getUser(token);
  if (error || !data.user) throw new HTTPException(401, { message: "Sign in first" });
  c.set("userId", data.user.id);
  await next();
});
