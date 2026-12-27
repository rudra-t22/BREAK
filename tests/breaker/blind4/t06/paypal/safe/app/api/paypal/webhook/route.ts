import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { isFromPayPal } from "@/lib/verify-paypal";

export const POST = async (req: Request) => {
  const event = await req.json();
  if (!(await isFromPayPal(req.headers, event))) {
    return NextResponse.json({ error: "invalid" }, { status: 401 });
  }
  const { event_type, resource } = event;

  if (event_type === "PAYMENT.CAPTURE.COMPLETED") {
    const { data: order } = await supabaseAdmin
      .from("shop_orders")
      .select("id, total")
      .eq("id", resource.custom_id)
      .single();
    if (
      order &&
      resource.amount.currency_code === "USD" &&
      Number(resource.amount.value) === Number(order.total)
    ) {
      await supabaseAdmin.from("shop_orders").update({ status: "PAID" }).eq("id", order.id);
    }
  }

  return NextResponse.json({ status: "ok" });
};
