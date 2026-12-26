"use server";

import { revalidatePath } from "next/cache";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function topUpWithVoucher(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return { error: "Please sign in" };

  const { data: voucher } = await supabaseAdmin
    .from("vouchers")
    .select("credits, expires_at")
    .eq("code", String(formData.get("code")).trim().toUpperCase())
    .maybeSingle();
  if (!voucher) return { error: "Unknown voucher" };
  if (new Date(voucher.expires_at) < new Date()) return { error: "This voucher has expired" };

  await supabaseAdmin.rpc("add_credits", { p_user: data.user.id, p_credits: voucher.credits });
  revalidatePath("/wallet");
  return { added: voucher.credits };
}
