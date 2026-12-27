import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export const POST = async (req: Request) => {
  const { event_type, resource } = await req.json();

  if (event_type === "PAYMENT.CAPTURE.COMPLETED") {
    await supabaseAdmin
      .from("shop_orders")
      .update({ status: "PAID" })
      .eq("id", resource.custom_id);
  }

  return NextResponse.json({ status: "ok" });
};
