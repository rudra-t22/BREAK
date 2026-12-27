"use server";

import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

async function playerId() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");
  return user.id;
}

export async function claimAchievement(achievementId: number) {
  const id = await playerId();

  const { data: achievement } = await supabaseAdmin
    .from("achievements")
    .update({ claimed_at: new Date().toISOString() })
    .eq("id", achievementId)
    .eq("user_id", id)
    .is("claimed_at", null)
    .select("reward")
    .maybeSingle();

  if (!achievement) throw new Error("Already claimed");

  await supabaseAdmin.rpc("grant_coins", { player: id, amount: achievement.reward });
}
