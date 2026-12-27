import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const body = await req.json();
  const { data: promo, error } = await supabaseAdmin
    .from("coupons")
    .select("id, value_cents")
    .eq("code", String(body.code).toUpperCase())
    .single();

  if (error || !promo) return NextResponse.json({ error: "not found" }, { status: 404 });

  const claim = await supabaseAdmin
    .from("coupon_redemptions")
    .insert({ coupon_id: promo.id, user_id: user.id });
  if (claim.error) return NextResponse.json({ error: "already used" }, { status: 409 });

  const { data: taken } = await supabaseAdmin.rpc("take_coupon_use", { p_coupon: promo.id });
  if (!taken) return NextResponse.json({ error: "sold out" }, { status: 410 });

  await supabaseAdmin.rpc("add_balance", { uid: user.id, cents: promo.value_cents });
  return NextResponse.json({ ok: true });
}
