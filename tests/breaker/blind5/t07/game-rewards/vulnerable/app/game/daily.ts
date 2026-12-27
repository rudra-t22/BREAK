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

  const { data: player } = await supabaseAdmin.from("players").select("last_daily_claim").eq("id", id).single();
  if (player?.last_daily_claim === today) {
    return { ok: false, message: "Come back tomorrow" };
  }

  await supabaseAdmin.from("players").update({ last_daily_claim: today }).eq("id", id);
  await supabaseAdmin.rpc("grant_coins", { player: id, amount: 100 });
  return { ok: true };
}
