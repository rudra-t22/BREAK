"use server";

import { z } from "zod";
import { createClient } from "@/lib/supabase/server";

function clampQty(value: FormDataEntryValue | null) {
  const n = Math.trunc(Number(value));
  return Number.isNaN(n) ? 1 : Math.min(Math.max(n, 1), 25);
}

export async function addToCart(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Please sign in");

  const productId = String(formData.get("productId"));
  const qty = clampQty(formData.get("qty"));

  await supabase
    .from("cart_items")
    .upsert({ user_id: data.user.id, product_id: productId, qty }, { onConflict: "user_id,product_id" });
}

const ticketSchema = z.object({
  eventId: z.string().uuid(),
  tickets: z.coerce.number().int().gte(1).lte(10),
});

export async function reserveTickets(formData: FormData) {
  const { eventId, tickets } = ticketSchema.parse(Object.fromEntries(formData));
  const supabase = await createClient();
  const { error } = await supabase.rpc("reserve_tickets", { p_event: eventId, p_count: tickets });
  if (error) throw error;
}
