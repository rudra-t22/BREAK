"use server";

import { createClient } from "@/lib/supabase/server";

type PlaceOrderInput = { productId: string; address: string; totalPrice: number };

export async function placeOrder({ productId, address, totalPrice }: PlaceOrderInput) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error("Please sign in first");

  const { data: order, error } = await supabase
    .from("orders")
    .insert({
      user_id: user.id,
      product_id: productId,
      address,
      total_price: totalPrice,
      status: "pending",
    })
    .select("id")
    .single();
  if (error) throw error;
  return order.id;
}
