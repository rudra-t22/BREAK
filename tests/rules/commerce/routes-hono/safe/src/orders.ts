import { Hono } from "hono";
import { sql } from "./db";
import { stripe } from "./stripe";

const orders = new Hono();

orders.post("/:id/confirm", async (c) => {
  const session = await stripe.checkout.sessions.retrieve(c.req.query("session_id")!);
  if (session.payment_status !== "paid") return c.json({ error: "Not paid" }, 402);
  await sql`UPDATE orders SET status = 'paid' WHERE id = ${session.metadata!.orderId}`;
  return c.json({ ok: true });
});

export default orders;
