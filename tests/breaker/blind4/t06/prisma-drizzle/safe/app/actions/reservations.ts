"use server";

import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { reservations } from "@/db/schema";
import { createClient } from "@/lib/supabase/server";
import { stripe } from "@/lib/stripe";

export async function confirmReservation(formData: FormData) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");

  const id = String(formData.get("reservationId"));
  const [held] = await db
    .select()
    .from(reservations)
    .where(and(eq(reservations.id, id), eq(reservations.userId, user.id)));
  if (!held?.checkoutSessionId) throw new Error("No checkout for this reservation");

  const session = await stripe.checkout.sessions.retrieve(held.checkoutSessionId);
  if (session.payment_status !== "paid") throw new Error("Not paid yet");

  await db
    .update(reservations)
    .set({ state: "paid", paidAt: new Date() })
    .where(and(eq(reservations.id, id), eq(reservations.userId, user.id)));
}
