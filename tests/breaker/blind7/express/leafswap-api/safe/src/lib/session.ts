import { createMiddleware } from "hono/factory";
import { sign, verify } from "hono/jwt";

export type Env = { Variables: { userId: number } };

function readSigningKey(): string {
  const value = process.env.JWT_SIGNING_KEY;
  if (!value || value.length < 32) throw new Error("JWT_SIGNING_KEY must be at least 32 characters");
  return value;
}

const signingKey = readSigningKey();

export function issueToken(userId: number) {
  const exp = Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 7;
  return sign({ sub: String(userId), exp }, signingKey, "HS256");
}

export const signedIn = createMiddleware<Env>(async (c, next) => {
  const token = c.req.header("Authorization")?.replace(/^Bearer /, "");
  if (!token) return c.json({ error: "Please sign in" }, 401);
  try {
    const claims = await verify(token, signingKey, "HS256");
    c.set("userId", Number(claims.sub));
  } catch {
    return c.json({ error: "Session expired" }, 401);
  }
  await next();
});
