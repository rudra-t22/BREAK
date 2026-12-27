import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const { id } = await request.json();
  const event = await stripe.events.retrieve(id);

  if (event.type === "checkout.session.async_payment_succeeded") {
    await supabaseAdmin
      .from("orders")
      .update({ status: "paid" })
      .eq("checkout_session_id", event.data.object.id);
  }
  return new Response("ok");
}
