import { Hono } from "hono";
import { sql } from "./db";
import { stripe } from "./stripe";

const orders = new Hono();

orders.post("/:id/confirm", async (c) => {
  const id = c.req.param("id");
  await sql`UPDATE orders SET status = 'paid' WHERE id = ${id}`;
  return c.json({ ok: true });
});

export default orders;
