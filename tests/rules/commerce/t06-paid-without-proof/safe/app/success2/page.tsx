import { stripe } from "@/lib/stripe";
import { supabase } from "@/lib/supabase";

export default async function Success({ searchParams }) {
  const { session_id } = await searchParams;
  const { payment_status, metadata } = await stripe.checkout.sessions.retrieve(session_id);
  if (payment_status !== "paid") return <h1>Not paid</h1>;
  await supabase.from("orders").update({ status: "paid" }).eq("id", metadata.order_id);
  await supabase.from("todos").update({ status: "completed" }).eq("id", metadata.todo_id);
  return <h1>Thank you!</h1>;
}
