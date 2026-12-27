"use server";

import { revalidatePath } from "next/cache";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function completeOrder(orderId: string, paypalOrderId: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");

  const { error } = await supabaseAdmin
    .from("orders")
    .update({ status: "completed", paid: true, payment_ref: paypalOrderId })
    .match({ id: orderId, user_id: user.id });

  if (error) throw new Error("Could not update order");
  revalidatePath("/orders");
}
