import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

const DAY = 24 * 60 * 60 * 1000;

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const cutoff = new Date(Date.now() - DAY).toISOString();
  const { data: claimed } = await supabaseAdmin
    .from("player_stats")
    .update({ last_daily_at: new Date().toISOString() })
    .eq("user_id", user.id)
    .or(`last_daily_at.is.null,last_daily_at.lt.${cutoff}`)
    .select("user_id");

  if (!claimed?.length) {
    return NextResponse.json({ error: "Come back tomorrow" }, { status: 429 });
  }

  await supabaseAdmin.rpc("add_coins", { uid: user.id, amount: 25 });
  return NextResponse.json({ ok: true });
}
