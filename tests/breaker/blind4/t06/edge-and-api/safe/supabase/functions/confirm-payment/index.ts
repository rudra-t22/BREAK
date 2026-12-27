import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";
import Stripe from "https://esm.sh/stripe@16.0.0?target=deno";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

serve(async (req) => {
  const token = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { paymentIntentId, ticketId } = await req.json();
  const intent = await stripe.paymentIntents.retrieve(paymentIntentId);
  if (intent.status !== "succeeded" || intent.metadata.ticketId !== ticketId) {
    return new Response("Payment not completed", { status: 402 });
  }

  const { error } = await admin
    .from("tickets")
    .update({ paid: true, stripe_payment_intent: intent.id })
    .eq("id", ticketId)
    .eq("holder_id", user.id);

  return new Response(JSON.stringify({ ok: !error }));
});
