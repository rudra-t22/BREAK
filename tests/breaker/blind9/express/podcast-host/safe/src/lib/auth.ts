import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { createMiddleware } from "hono/factory";
import { sign, verify } from "hono/jwt";
import { sql } from "./sql";

export type HostEnv = { Variables: { hostId: string } };

export function hashSecret(password: string, salt = randomBytes(16).toString("hex")) {
  return { salt, hash: scryptSync(password, salt, 64).toString("hex") };
}

export function sameSecret(password: string, salt: string, expected: string) {
  return timingSafeEqual(Buffer.from(hashSecret(password, salt).hash, "hex"), Buffer.from(expected, "hex"));
}

export function mintToken(hostId: string) {
  return sign({ sub: hostId, exp: Math.floor(Date.now() / 1000) + 86400 * 7 }, process.env.TOKEN_SECRET!);
}

export const hostRequired = createMiddleware<HostEnv>(async (c, next) => {
  const raw = c.req.header("Authorization")?.split(" ")[1];
  if (!raw) return c.json({ error: "unauthorised" }, 401);
  try {
    const claims = await verify(raw, process.env.TOKEN_SECRET!);
    c.set("hostId", String(claims.sub));
  } catch {
    return c.json({ error: "unauthorised" }, 401);
  }
  await next();
});

export const curatorRequired = createMiddleware<HostEnv>(async (c, next) => {
  const [row] = await sql`select kind from hosts where id = ${c.get("hostId")}`;
  if (row?.kind !== "curator") return c.json({ error: "forbidden" }, 403);
  await next();
});
