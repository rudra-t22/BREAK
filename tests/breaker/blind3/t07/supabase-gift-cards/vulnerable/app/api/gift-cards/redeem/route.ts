import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { code } = await request.json();
  const { data: card } = await supabaseAdmin.from("gift_cards").select("*").eq("code", code).single();
  if (!card) return NextResponse.json({ error: "Card not found" }, { status: 404 });
  if (card.redeemed_at) return NextResponse.json({ error: "Card already used" }, { status: 409 });

  await supabaseAdmin
    .from("gift_cards")
    .update({ redeemed_at: new Date().toISOString(), redeemed_by: data.user.id })
    .eq("id", card.id);

  return NextResponse.json({ amount: card.amount });
}
