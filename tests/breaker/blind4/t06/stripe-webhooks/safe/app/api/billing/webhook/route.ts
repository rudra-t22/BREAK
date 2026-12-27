import type Stripe from "stripe";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const incoming = (await request.json()) as { id?: string };
  if (!incoming.id?.startsWith("evt_")) return new Response("bad request", { status: 400 });

  const event = await stripe.events.retrieve(incoming.id);

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as Stripe.Checkout.Session;
    if (session.payment_status === "paid") {
      await supabaseAdmin
        .from("memberships")
        .update({ tier: "premium" })
        .eq("user_id", session.client_reference_id);
    }
  }

  return new Response("ok");
}
