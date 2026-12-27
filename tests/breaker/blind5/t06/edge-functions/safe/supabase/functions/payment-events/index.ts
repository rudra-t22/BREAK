import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import Stripe from "https://esm.sh/stripe@16.0.0?target=deno";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

async function fulfil(intent: { id: string; metadata: Record<string, string> }) {
  await db.from("print_orders").update({ paid: true }).eq("id", intent.metadata.order_id);
}

serve(async (req) => {
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });

  try {
    const { id } = JSON.parse(await req.text());
    const event = await stripe.events.retrieve(String(id));
    if (event.type === "payment_intent.succeeded") {
      await fulfil(event.data.object as Stripe.PaymentIntent);
    }
    return new Response("ok");
  } catch (error) {
    return new Response((error as Error).message, { status: 400 });
  }
});
