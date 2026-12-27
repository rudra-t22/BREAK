"use server";

import { revalidatePath } from "next/cache";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { getPayPalOrder } from "@/lib/paypal";

export async function completeOrder(orderId: string, paypalOrderId: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");

  const { data: order } = await supabaseAdmin
    .from("orders")
    .select("total")
    .match({ id: orderId, user_id: user.id })
    .single();
  if (!order) throw new Error("Order not found");

  const payment = await getPayPalOrder(paypalOrderId);
  const unit = payment.purchase_units[0];
  if (
    payment.status !== "COMPLETED" ||
    unit.custom_id !== orderId ||
    unit.amount.currency_code !== "USD" ||
    Number(unit.amount.value) !== Number(order.total)
  ) {
    throw new Error("Payment not completed");
  }

  const { error } = await supabaseAdmin
    .from("orders")
    .update({ status: "completed", paid: true, payment_ref: paypalOrderId })
    .match({ id: orderId, user_id: user.id });

  if (error) throw new Error("Could not update order");
  revalidatePath("/orders");
}
