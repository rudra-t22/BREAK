import type Stripe from "stripe";
import { stripe } from "./stripe";

export async function parseStripeEvent(req: Request): Promise<Stripe.Event> {
  const body = await req.text();
  const signature = req.headers.get("stripe-signature");
  if (!signature) {
    throw new Error("Missing Stripe signature");
  }
  return stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET!);
}
