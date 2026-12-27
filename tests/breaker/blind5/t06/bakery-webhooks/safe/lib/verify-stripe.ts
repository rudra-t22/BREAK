import type Stripe from "stripe";
import { stripe } from "./stripe";

export async function verifyStripeEvent(req: Request, secret: string): Promise<Stripe.Event | null> {
  const signature = req.headers.get("stripe-signature");
  if (!signature) return null;
  const payload = await req.text();
  try {
    return stripe.webhooks.constructEvent(payload, signature, secret);
  } catch {
    return null;
  }
}
