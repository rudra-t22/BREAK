import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";
import Stripe from "https://esm.sh/stripe@16.0.0?target=deno";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

Deno.serve(async (req) => {
  const signature = req.headers.get("Stripe-Signature")!;
  const payload = await stripe.webhooks.constructEventAsync(
    await req.text(),
    signature,
    Deno.env.get("STRIPE_WEBHOOK_SIGNING_SECRET")!,
  );

  if (payload.type === "invoice.paid") {
    const invoice = payload.data.object as Stripe.Invoice;
    await supabase
      .from("subscriptions")
      .upsert({ customer_id: invoice.customer, active: true });
  }

  return new Response(JSON.stringify({ received: true }), { status: 200 });
});
