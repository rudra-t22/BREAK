import { stripe } from "@/lib/stripe";

export async function readStripeEvent(req: Request) {
  const signature = req.headers.get("stripe-signature");
  if (!signature) return null;
  try {
    return await stripe.webhooks.constructEventAsync(
      await req.text(),
      signature,
      process.env.STRIPE_WEBHOOK_SECRET!,
    );
  } catch {
    return null;
  }
}
