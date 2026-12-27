"use server";

import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

async function playerId() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");
  return user.id;
}

const loadChest = async (chestId: number, owner: string) => {
  const { data } = await supabaseAdmin
    .from("chests")
    .select("*")
    .eq("id", chestId)
    .eq("user_id", owner)
    .maybeSingle();
  return data;
};

export const openChest = async (chestId: number) => {
  const id = await playerId();
  const chest = await loadChest(chestId, id);
  if (!chest || chest.opened) return null;

  const { error } = await supabaseAdmin.from("chests").update({ opened: true }).eq("id", chest.id);
  if (error) return null;

  await supabaseAdmin.rpc("grant_coins", { player: id, amount: chest.coins });
  return chest.coins;
};
