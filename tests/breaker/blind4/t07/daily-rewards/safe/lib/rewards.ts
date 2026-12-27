import { supabaseAdmin } from "./supabase/admin";

export const today = () => new Date().toISOString().slice(0, 10);

export async function recordSpin(userId: string) {
  const { data } = await supabaseAdmin
    .from("player_stats")
    .update({ last_spin_on: today() })
    .eq("user_id", userId)
    .or(`last_spin_on.is.null,last_spin_on.neq.${today()}`)
    .select("user_id");
  return Boolean(data?.length);
}
