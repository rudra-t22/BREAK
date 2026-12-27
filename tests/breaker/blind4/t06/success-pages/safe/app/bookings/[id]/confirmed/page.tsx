import { notFound, redirect } from "next/navigation";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export default async function Confirmed(props: { params: Promise<{ id: string }> }) {
  const { id } = await props.params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: booking } = await supabaseAdmin
    .from("bookings")
    .select("id, starts_at, payment_intent_id")
    .eq("id", id)
    .eq("guest_id", user.id)
    .single();
  if (!booking) notFound();

  const intent = await stripe.paymentIntents.retrieve(booking.payment_intent_id);
  if (intent.status === "succeeded" && intent.metadata.bookingId === booking.id) {
    await supabaseAdmin.from("bookings").update({ payment_status: "paid" }).eq("id", booking.id);
  }

  return <p>See you on {new Date(booking.starts_at).toDateString()}.</p>;
}
