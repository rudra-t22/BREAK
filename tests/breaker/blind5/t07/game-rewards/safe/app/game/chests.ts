"use server";

import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

async function playerId() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");
  return user.id;
}

const markOpened = async (chestId: number, owner: string) => {
  const { data } = await supabaseAdmin
    .from("chests")
    .update({ opened: true })
    .eq("id", chestId)
    .eq("user_id", owner)
    .eq("opened", false)
    .select("coins")
    .maybeSingle();
  return data;
};

export const openChest = async (chestId: number) => {
  const id = await playerId();
  const chest = await markOpened(chestId, id);
  if (!chest) return null;

  await supabaseAdmin.rpc("grant_coins", { player: id, amount: chest.coins });
  return chest.coins;
};
