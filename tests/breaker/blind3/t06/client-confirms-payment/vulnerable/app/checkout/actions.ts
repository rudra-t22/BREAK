"use server";

import { revalidatePath } from "next/cache";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function onPaymentSuccess(orderId: string) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Not signed in");

  await supabaseAdmin.from("orders").update({ is_paid: true }).match({ id: orderId, user_id: data.user.id });
  revalidatePath("/orders");
}
