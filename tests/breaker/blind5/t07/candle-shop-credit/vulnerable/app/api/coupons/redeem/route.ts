import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Please log in" }, { status: 401 });

  const { code } = await req.json();
  const { data: coupon } = await supabaseAdmin
    .from("coupons")
    .select("*")
    .eq("code", String(code).toUpperCase())
    .eq("active", true)
    .maybeSingle();
  if (!coupon) return NextResponse.json({ error: "Invalid coupon" }, { status: 404 });

  const { data: previous } = await supabaseAdmin
    .from("coupon_redemptions")
    .select("id")
    .eq("code", coupon.code)
    .eq("user_id", user.id)
    .maybeSingle();
  if (previous) return NextResponse.json({ error: "Already used" }, { status: 409 });

  await supabaseAdmin.from("coupon_redemptions").insert({ code: coupon.code, user_id: user.id });
  await supabaseAdmin.rpc("add_store_credit", { target: user.id, cents: coupon.credit_cents });

  return NextResponse.json({ added: coupon.credit_cents });
}
