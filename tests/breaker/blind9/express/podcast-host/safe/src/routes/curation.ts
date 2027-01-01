import { Hono } from "hono";
import { curatorRequired, hostRequired, type HostEnv } from "../lib/auth";
import { sql } from "../lib/sql";

export const curation = new Hono<HostEnv>();

curation.use("*", hostRequired);

curation.post("/episodes/:id/feature", curatorRequired, async (c) => {
  await sql`update episodes set featured = true where id = ${c.req.param("id")}`;
  return c.json({ ok: true });
});

curation.delete("/hosts/:id", curatorRequired, async (c) => {
  const id = c.req.param("id");
  await sql.begin(async (tx) => {
    await tx`delete from episodes where host_id = ${id}`;
    await tx`delete from hosts where id = ${id}`;
  });
  return c.body(null, 204);
});

curation.get("/hosts", curatorRequired, async (c) => {
  return c.json(await sql`select id, email, display_name, kind from hosts order by display_name`);
});
