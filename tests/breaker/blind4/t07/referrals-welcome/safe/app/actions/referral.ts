"use server";

import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function applyReferral(referralCode: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");

  const { data: referrer } = await supabaseAdmin
    .from("profiles")
    .select("id")
    .eq("referral_code", referralCode)
    .single();
  if (!referrer || referrer.id === user.id) return { error: "Invalid code" };

  const { data: updated } = await supabaseAdmin
    .from("profiles")
    .update({ referred_by: referrer.id })
    .eq("id", user.id)
    .is("referred_by", null)
    .select("id");
  if (!updated?.length) return { error: "You already used a referral code" };

  await supabaseAdmin.rpc("add_credits", { uid: referrer.id, amount: 50 });
  await supabaseAdmin.rpc("add_credits", { uid: user.id, amount: 50 });

  return { success: true };
}
