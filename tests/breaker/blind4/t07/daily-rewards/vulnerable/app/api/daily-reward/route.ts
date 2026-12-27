import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

const DAY = 24 * 60 * 60 * 1000;

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { data: stats } = await supabaseAdmin
    .from("player_stats")
    .select("coins, last_daily_at")
    .eq("user_id", user.id)
    .single();
  if (!stats) return NextResponse.json({ error: "No stats" }, { status: 404 });

  const last = stats.last_daily_at ? new Date(stats.last_daily_at).getTime() : 0;
  if (Date.now() - last < DAY) {
    return NextResponse.json({ error: "Come back tomorrow" }, { status: 429 });
  }

  await supabaseAdmin
    .from("player_stats")
    .update({ coins: stats.coins + 25, last_daily_at: new Date().toISOString() })
    .eq("user_id", user.id);

  return NextResponse.json({ coins: stats.coins + 25 });
}
