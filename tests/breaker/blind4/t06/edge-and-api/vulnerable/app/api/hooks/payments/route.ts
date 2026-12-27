import type Stripe from "stripe";
import { parseStripeEvent } from "@/lib/stripe-events";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const event = await parseStripeEvent(req);

  if (event.type === "payment_intent.succeeded") {
    const intent = event.data.object as Stripe.PaymentIntent;
    await supabaseAdmin
      .from("purchases")
      .update({ fulfilled: true })
      .eq("intent_id", intent.id);
  }

  return Response.json({ received: true });
}
