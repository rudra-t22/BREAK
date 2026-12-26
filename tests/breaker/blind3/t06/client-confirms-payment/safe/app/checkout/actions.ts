"use server";

import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function placeOrder(productId: string) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Not signed in");

  const { data: product } = await supabase.from("products").select("id, price").eq("id", productId).single();
  if (!product) throw new Error("Product not found");

  const { data: order } = await supabaseAdmin
    .from("orders")
    .insert({
      user_id: data.user.id,
      product_id: product.id,
      total: product.price,
      status: product.price === 0 ? "paid" : "awaiting_payment",
    })
    .select("id")
    .single();
  return order?.id;
}
