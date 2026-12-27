import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { paypal } from "@/lib/paypal";

export async function POST(req: Request) {
  const { orderID, shopOrderId } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const { data: order } = await supabaseAdmin
    .from("shop_orders")
    .select("total")
    .eq("id", shopOrderId)
    .eq("buyer_id", user.id)
    .single();
  if (!order) return NextResponse.json({ error: "not found" }, { status: 404 });

  const capture = await paypal(`/v2/checkout/orders/${encodeURIComponent(orderID)}/capture`, {
    method: "POST",
  });
  const unit = capture.purchase_units?.[0]?.payments?.captures?.[0];

  if (
    capture.status !== "COMPLETED" ||
    unit?.custom_id !== shopOrderId ||
    unit.amount.currency_code !== "USD" ||
    Number(unit.amount.value) !== Number(order.total)
  ) {
    return NextResponse.json({ error: "not paid" }, { status: 402 });
  }

  await supabaseAdmin
    .from("shop_orders")
    .update({ status: "PAID", capture_id: unit.id })
    .eq("id", shopOrderId)
    .eq("buyer_id", user.id);

  return NextResponse.json({ ok: true });
}
