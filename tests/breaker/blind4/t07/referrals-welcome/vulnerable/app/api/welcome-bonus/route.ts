import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

const WELCOME_CREDITS = 500;

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const { data: profile } = await supabaseAdmin
    .from("profiles")
    .select("welcome_claimed, credits")
    .eq("id", user.id)
    .single();

  if (profile?.welcome_claimed) {
    return NextResponse.json({ error: "already claimed" }, { status: 400 });
  }

  const { error } = await supabaseAdmin
    .from("profiles")
    .update({ welcome_claimed: true, credits: (profile?.credits ?? 0) + WELCOME_CREDITS })
    .eq("id", user.id);

  return NextResponse.json({ ok: !error });
}
