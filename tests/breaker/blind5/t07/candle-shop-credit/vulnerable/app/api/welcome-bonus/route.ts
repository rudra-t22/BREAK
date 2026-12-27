import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Please log in" }, { status: 401 });

  const { data: profile } = await supabaseAdmin
    .from("profiles")
    .select("store_credit_cents, welcome_claimed")
    .eq("id", user.id)
    .single();
  if (profile?.welcome_claimed) {
    return NextResponse.json({ error: "Bonus already claimed" }, { status: 400 });
  }

  const { error } = await supabaseAdmin
    .from("profiles")
    .update({ welcome_claimed: true, store_credit_cents: (profile?.store_credit_cents ?? 0) + 500 })
    .eq("id", user.id);
  if (error) return NextResponse.json({ error: "Try again" }, { status: 500 });

  return NextResponse.json({ added: 500 });
}
