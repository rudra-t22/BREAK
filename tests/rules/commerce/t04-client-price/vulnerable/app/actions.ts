"use server";

import { db } from "@/lib/db";
import { orders } from "@/lib/schema";
import { supabase } from "@/lib/supabase";

export async function placeOrder(formData: FormData) {
  const price = Number(formData.get("price"));
  await supabase.from("orders").insert({
    product_id: formData.get("productId"),
    total_price: price,
  });
}

export async function buyNow({ productId, total }: { productId: string; total: number }) {
  await db.insert(orders).values({ productId, total });
}
