import { NextResponse } from "next/server";
import { isGenuinePayPalEvent } from "@/lib/paypal";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const event = await request.json();
  if (!(await isGenuinePayPalEvent(request.headers, event))) {
    return NextResponse.json({ error: "Verification failed" }, { status: 400 });
  }

  if (event.event_type === "PAYMENT.CAPTURE.COMPLETED") {
    await supabaseAdmin
      .from("orders")
      .update({ status: "paid", paid_at: new Date().toISOString() })
      .eq("paypal_order_id", event.resource.supplementary_data.related_ids.order_id);
  }
  return NextResponse.json({ status: "ok" });
}
