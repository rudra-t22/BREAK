import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { data: coupon } = await supabaseAdmin.from("coupons").select("*").eq("code", code).single();
  if (!coupon) return NextResponse.json({ error: "Invalid code" }, { status: 404 });

  const { error } = await supabaseAdmin
    .from("coupon_redemptions")
    .insert({ coupon_id: coupon.id, user_id: user.id });
  if (error) return NextResponse.json({ error: "Already used" }, { status: 409 });

  const { data: taken } = await supabaseAdmin.rpc("take_coupon_use", { p_coupon: coupon.id });
  if (!taken) return NextResponse.json({ error: "Sold out" }, { status: 410 });

  await supabaseAdmin.rpc("add_balance", { uid: user.id, cents: coupon.value_cents });

  return NextResponse.json({ added: coupon.value_cents });
}
