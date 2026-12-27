import Stripe from "https://esm.sh/stripe@16.0.0?target=deno";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

Deno.serve(async (req) => {
  const signature = req.headers.get("Stripe-Signature");
  let event;
  try {
    event = await stripe.webhooks.constructEventAsync(
      await req.text(),
      signature!,
      Deno.env.get("STRIPE_WEBHOOK_SECRET")!,
    );
  } catch {
    return new Response("Bad signature", { status: 400 });
  }

  const { type, data } = event;
  switch (type) {
    case "checkout.session.completed":
      if (data.object.payment_status === "paid") {
        await supabase
          .from("font_licenses")
          .update({ status: "paid" })
          .eq("checkout_session_id", data.object.id);
      }
      break;
    default:
      console.log("Unhandled event", type);
  }

  return new Response(JSON.stringify({ received: true }), {
    headers: { "Content-Type": "application/json" },
  });
});
