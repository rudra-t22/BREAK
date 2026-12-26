"use server";

import { getProduct } from "@/lib/products";

export async function quote(formData: FormData) {
  const quantity = parseInt(formData.get("quantity") as string, 10);
  const product = await getProduct(formData.get("productId"));
  return quantity * product.priceInCents;
}

export async function sum(items: { id: string; quantity: number }[]) {
  return items.reduce((total, item) => total + PRICES[item.id].price * item.quantity, 0);
}
