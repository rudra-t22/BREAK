"use server";

import { revalidatePath } from "next/cache";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function redeemCard(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return { error: "Please sign in" };

  const { data: credits, error } = await supabaseAdmin.rpc("redeem_gift_card", {
    p_code: String(formData.get("code")),
    p_user: data.user.id,
  });
  if (error) return { error: "This card isn't valid any more" };
  revalidatePath("/wallet");
  return { added: credits };
}

export async function useVoucher(code: string) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return { error: "Please sign in" };

  const { data: voucher } = await supabaseAdmin.from("vouchers").select("code, credits").eq("code", code).single();
  if (!voucher) return { error: "Unknown voucher" };

  const { error } = await supabaseAdmin
    .from("voucher_uses")
    .insert({ voucher_code: voucher.code, user_id: data.user.id });
  if (error) return { error: "You already used this voucher" };

  await supabaseAdmin.rpc("add_credits", { p_user: data.user.id, p_credits: voucher.credits });
  return { added: voucher.credits };
}
