"use server";

import { createClient } from "@/lib/supabase/server";

export async function placeOrder(productId: string, address: string) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error("Please sign in first");

  const { data: product } = await supabase.from("products").select("price").eq("id", productId).single();
  if (!product) throw new Error("Product not found");

  const { error } = await supabase.from("orders").insert({
    user_id: user.id,
    product_id: productId,
    address,
    total_price: product.price,
    status: "pending",
  });
  if (error) throw error;
}
