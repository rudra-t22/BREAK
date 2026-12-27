"use server";

import { z } from "zod";
import { createClient } from "@/lib/supabase/server";

export async function addToCart(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Please sign in");

  const productId = String(formData.get("productId"));
  const qty = Number(formData.get("qty"));

  await supabase.from("cart_items").upsert(
    { user_id: data.user.id, product_id: productId, qty },
    { onConflict: "user_id,product_id" },
  );
}

const ticketSchema = z.object({
  eventId: z.string().uuid(),
  tickets: z.coerce.number().max(10, "You can buy at most 10 tickets"),
});

export async function reserveTickets(formData: FormData) {
  const { eventId, tickets } = ticketSchema.parse(Object.fromEntries(formData));
  const supabase = await createClient();
  const { error } = await supabase.rpc("reserve_tickets", { p_event: eventId, p_count: tickets });
  if (error) throw error;
}
