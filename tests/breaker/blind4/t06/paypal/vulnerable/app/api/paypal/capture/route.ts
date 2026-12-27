import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { paypal } from "@/lib/paypal";

export async function POST(req: Request) {
  const { orderID, shopOrderId } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const capture = await paypal(`/v2/checkout/orders/${orderID}/capture`, { method: "POST" });

  await supabaseAdmin
    .from("shop_orders")
    .update({ status: "PAID", capture_id: capture.id })
    .eq("id", shopOrderId)
    .eq("buyer_id", user.id);

  return NextResponse.json(capture);
}
