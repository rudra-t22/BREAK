"use server";

import { revalidatePath } from "next/cache";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function finalizeBooking(bookingId: string, paymentIntentId: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");

  const intent = await stripe.paymentIntents.retrieve(paymentIntentId);
  if (intent.status !== "succeeded") throw new Error("Payment not completed");
  if (intent.metadata.bookingId !== bookingId) throw new Error("Wrong payment");

  await supabaseAdmin
    .from("bookings")
    .update({ status: "paid", payment_intent_id: intent.id })
    .eq("id", bookingId)
    .eq("user_id", user.id)
    .eq("status", "pending");

  revalidatePath("/bookings");
}
