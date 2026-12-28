import { Hono } from "hono";
import Stripe from "stripe";
import { sql } from "./db";
import orders from "./orders";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
const app = new Hono();

app.route("/orders", orders);

app.post("/webhooks/stripe", async (c) => {
  const signature = c.req.header("stripe-signature")!;
  const event = await stripe.webhooks.constructEventAsync(
    await c.req.text(),
    signature,
    process.env.STRIPE_WEBHOOK_SECRET!,
  );
  if (event.type === "checkout.session.completed") {
    await sql`UPDATE orders SET status = 'paid' WHERE id = ${event.data.object.metadata.orderId}`;
  }
  return c.json({ received: true });
});

export default app;
