import type Stripe from "stripe";
import { stripe } from "@/lib/stripe";
import { fulfilOrder } from "@/lib/fulfil";

export async function POST(req: Request) {
  const event = stripe.webhooks.constructEvent(
    await req.text(),
    req.headers.get("stripe-signature")!,
    process.env.STRIPE_WEBHOOK_SECRET!,
  );

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as Stripe.Checkout.Session;
    if (session.payment_status === "paid") {
      await fulfilOrder(session.metadata!.orderId, session.metadata!.userId);
    }
  }

  return new Response(null, { status: 200 });
}
