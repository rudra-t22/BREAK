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
    .select("id, value_cents, times_used, max_uses")
    .eq("code", String(body.code).toUpperCase())
    .single();

  if (error || !promo) return NextResponse.json({ error: "not found" }, { status: 404 });
  if (promo.times_used >= promo.max_uses) {
    return NextResponse.json({ error: "sold out" }, { status: 410 });
  }

  await supabaseAdmin
    .from("coupons")
    .update({ times_used: promo.times_used + 1 })
    .eq("id", promo.id);

  await supabaseAdmin.rpc("add_balance", { uid: user.id, cents: promo.value_cents });
  return NextResponse.json({ ok: true });
}
