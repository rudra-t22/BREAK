"use server";

import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

async function playerId() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");
  return user.id;
}

export async function claimDailyReward() {
  const id = await playerId();
  const today = new Date().toISOString().slice(0, 10);

  const { data: rows } = await supabaseAdmin
    .from("players")
    .update({ last_daily_claim: today })
    .eq("id", id)
    .or(`last_daily_claim.is.null,last_daily_claim.lt.${today}`)
    .select("id");
  if (!rows?.length) {
    return { ok: false, message: "Come back tomorrow" };
  }

  await supabaseAdmin.rpc("grant_coins", { player: id, amount: 100 });
  return { ok: true };
}
