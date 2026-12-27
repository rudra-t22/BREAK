"use server";
export async function completePurchase(orderId: string) {
  const update = { payment_status: "paid" };
  await supabase.from("orders").update(update).eq("id", orderId);
}
