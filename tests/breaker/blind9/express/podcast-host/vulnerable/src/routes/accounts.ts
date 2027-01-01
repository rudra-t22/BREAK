import { Hono } from "hono";
import { hashSecret, hostRequired, mintToken, sameSecret, type HostEnv } from "../lib/auth";
import { sql } from "../lib/sql";

export const accounts = new Hono<HostEnv>();

accounts.post("/signup", async (c) => {
  const { email, password, displayName } = await c.req.json();
  if (!email || !displayName || String(password).length < 10) return c.json({ error: "invalid" }, 400);
  const { salt, hash } = hashSecret(String(password));
  const [host] = await sql`
    insert into hosts (email, secret_hash, salt, display_name)
    values (${String(email).toLowerCase()}, ${hash}, ${salt}, ${String(displayName)})
    on conflict (email) do nothing
    returning id`;
  if (!host) return c.json({ error: "taken" }, 409);
  return c.json({ token: await mintToken(host.id) }, 201);
});

accounts.post("/token", async (c) => {
  const { email, password } = await c.req.json();
  const [host] = await sql`select * from hosts where email = ${String(email).toLowerCase()}`;
  if (!host || !sameSecret(String(password), host.salt, host.secret_hash)) return c.json({ error: "denied" }, 401);
  return c.json({ token: await mintToken(host.id) });
});

accounts.patch("/me", hostRequired, async (c) => {
  const body = await c.req.json();
  const allowed = ["display_name", "website", "kind"] as const;
  const changes = Object.fromEntries(allowed.filter((k) => typeof body[k] === "string").map((k) => [k, body[k]]));
  if (Object.keys(changes).length === 0) return c.json({ error: "nothing to change" }, 400);
  await sql`update hosts set ${sql(changes)} where id = ${c.get("hostId")}`;
  return c.json({ ok: true });
});
