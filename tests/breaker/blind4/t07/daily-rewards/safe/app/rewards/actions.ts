"use server";

import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { today } from "@/lib/rewards";

export async function claimCheckIn() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { ok: false };

  const { error } = await supabaseAdmin.from("daily_claims").insert({ user_id: user.id, claim_date: today() });
  if (error) return { ok: false, message: "Already checked in" };

  await supabaseAdmin.rpc("add_coins", { uid: user.id, amount: 10 });
  return { ok: true };
}
