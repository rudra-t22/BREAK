import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { code } = await request.json();
  const { data: cart } = await supabaseAdmin.from("carts").select("total").eq("user_id", data.user.id).single();
  const { data: card } = await supabaseAdmin.from("gift_cards").select("id, balance").eq("code", code).single();
  if (!cart || !card || card.balance < cart.total) {
    return NextResponse.json({ error: "Not enough balance" }, { status: 402 });
  }

  await supabaseAdmin.from("gift_cards").update({ balance: card.balance - cart.total }).eq("id", card.id);
  return NextResponse.json({ remaining: card.balance - cart.total });
}
