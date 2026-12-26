"use server";

import { stripe } from "@/lib/stripe";
import { supabase } from "@/lib/supabase";
import { requireAdmin } from "@/lib/auth";

// The shop owner decides what a product costs.
export async function addProduct(formData: FormData) {
  await requireAdmin();
  const price = Number(formData.get("price"));
  await supabase.from("products").insert({ name: formData.get("name"), price });
  await stripe.prices.create({ unit_amount: price * 100, currency: "usd", product: "prod_1" });
}

export async function convert(amount: number) {
  const response = await fetch("https://rates.example/usd");
  const { price } = await response.json();
  await supabase.from("orders").update({ price }).eq("id", 1);
  return amount;
}
