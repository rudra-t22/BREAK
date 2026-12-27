import type Stripe from "stripe";

export async function parseStripeEvent(req: Request): Promise<Stripe.Event> {
  const body = await req.text();
  if (!req.headers.get("stripe-signature")) {
    throw new Error("Missing Stripe signature");
  }
  return JSON.parse(body) as Stripe.Event;
}
