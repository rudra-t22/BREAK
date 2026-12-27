import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

const WELCOME_CREDITS = 500;

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const { data, error } = await supabaseAdmin
    .from("profiles")
    .update({ welcome_claimed: true })
    .eq("id", user.id)
    .eq("welcome_claimed", false)
    .select("id");

  if (error || data.length === 0) {
    return NextResponse.json({ error: "already claimed" }, { status: 400 });
  }

  await supabaseAdmin.rpc("add_credits", { uid: user.id, amount: WELCOME_CREDITS });
  return NextResponse.json({ ok: true });
}
