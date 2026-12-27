import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Please log in" }, { status: 401 });

  const { code } = await req.json();
  const { data: card } = await supabaseAdmin
    .from("gift_cards")
    .update({ redeemed: true, redeemed_by: user.id })
    .eq("code", code)
    .eq("redeemed", false)
    .select()
    .maybeSingle();
  if (!card) return NextResponse.json({ error: "Card unknown or already redeemed" }, { status: 400 });

  await supabaseAdmin.rpc("add_store_credit", { target: user.id, cents: card.amount_cents });

  return NextResponse.json({ added: card.amount_cents });
}
