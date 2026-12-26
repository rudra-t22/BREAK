import { createClient } from "@/lib/supabase/server";
import { stripe } from "@/lib/stripe";

export default async function Success({ searchParams }: { searchParams: Promise<{ session_id: string }> }) {
  const { session_id } = await searchParams;
  const { payment_status, metadata } = await stripe.checkout.sessions.retrieve(session_id);
  if (payment_status === "paid") {
    const supabase = await createClient();
    await supabase.from("orders").update({ status: "paid" }).eq("id", metadata!.order_id);
  }
  return <h1>Thank you!</h1>;
}
