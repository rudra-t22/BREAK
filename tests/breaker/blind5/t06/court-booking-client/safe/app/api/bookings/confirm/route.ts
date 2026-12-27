import { NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { bookingId, paymentIntentId } = await request.json();
  if (!bookingId || !paymentIntentId?.startsWith("pi_")) {
    return NextResponse.json({ error: "Missing payment details" }, { status: 400 });
  }

  const intent = await stripe.paymentIntents.retrieve(paymentIntentId);
  if (intent.status !== "succeeded" || intent.metadata.bookingId !== bookingId) {
    return NextResponse.json({ error: "Payment not completed" }, { status: 402 });
  }

  const { data, error } = await supabaseAdmin
    .from("bookings")
    .update({ status: "paid", payment_intent_id: intent.id })
    .eq("id", bookingId)
    .eq("user_id", user.id)
    .eq("status", "pending")
    .select()
    .single();

  if (error) return NextResponse.json({ error: "Could not confirm" }, { status: 500 });
  return NextResponse.json({ booking: data });
}
