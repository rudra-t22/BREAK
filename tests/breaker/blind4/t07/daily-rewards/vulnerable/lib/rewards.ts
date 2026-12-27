import { supabaseAdmin } from "./supabase/admin";

export const today = () => new Date().toISOString().slice(0, 10);

export async function hasSpunToday(userId: string) {
  const { data } = await supabaseAdmin
    .from("player_stats")
    .select("last_spin_on")
    .eq("user_id", userId)
    .single();
  return data?.last_spin_on === today();
}

export async function recordSpin(userId: string) {
  await supabaseAdmin.from("player_stats").update({ last_spin_on: today() }).eq("user_id", userId);
}
