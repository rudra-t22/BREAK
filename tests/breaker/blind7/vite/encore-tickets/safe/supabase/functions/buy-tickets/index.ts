import { serve } from "https://deno.land/std@0.190.0/http/server.ts";
import Stripe from "https://esm.sh/stripe@14.21.0";
import { corsHeaders, currentUser, reply, service } from "../_shared/util.ts";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!, { apiVersion: "2023-10-16" });

serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  const user = await currentUser(req);
  if (!user) return reply({ error: "Sign in first" }, 401);

  const { eventId, quantity, promo } = await req.json();
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 8) {
    return reply({ error: "You can buy 1 to 8 tickets" }, 400);
  }
  const { data: event } = await service.from("events").select("*").eq("id", eventId).single();
  if (!event) return reply({ error: "Unknown event" }, 404);

  let percentOff = 0;
  if (promo) {
    const { data: claimed } = await service.rpc("claim_promo", { p_code: String(promo) });
    if (!claimed) return reply({ error: "Promo code is not valid" }, 400);
    percentOff = claimed;
  }

  const total = Math.round((event.price_cents * quantity * (100 - percentOff)) / 100);
  const { data: order } = await service.from("ticket_orders").insert({ user_id: user.id, event_id: event.id, quantity, total_cents: total }).select().single();

  const origin = Deno.env.get("SITE_URL")!;
  const thankYou = `${origin}/thank-you?order=${order.id}`;
  if (total <= 0) return reply({ redirect: thankYou });

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    customer_email: user.email,
    line_items: [{
      quantity: 1,
      price_data: { currency: "usd", unit_amount: total, product_data: { name: event.title } },
    }],
    success_url: thankYou,
    cancel_url: `${origin}/events/${event.slug}`,
  });
  await service.from("ticket_orders").update({ stripe_session_id: session.id }).eq("id", order.id);
  return reply({ redirect: session.url });
});
