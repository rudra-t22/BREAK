import { stripe } from "@/lib/stripe";
import { supabase } from "@/lib/supabase";

export default async function Return({ searchParams }) {
  const { session_id } = await searchParams;
  const { status, metadata } = await stripe.checkout.sessions.retrieve(session_id);
  if (status === "complete") {
    await supabase.from("orders").update({ status: "paid" }).eq("id", metadata.order_id);
  }
  return <h1>Thank you!</h1>;
}
