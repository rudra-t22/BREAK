"use server";

import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { reservations } from "@/db/schema";
import { createClient } from "@/lib/supabase/server";

export async function confirmReservation(formData: FormData) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");

  const id = String(formData.get("reservationId"));

  await db
    .update(reservations)
    .set({ state: "paid", paidAt: new Date() })
    .where(and(eq(reservations.id, id), eq(reservations.userId, user.id)));
}
