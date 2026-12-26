"use server";

import { db } from "@/lib/db";
import { orders } from "@/lib/schema";

export async function placeOrder(input: { productId: string; total: number }) {
  await db.insert(orders).values({ productId: input.productId, total: input.total });
}
