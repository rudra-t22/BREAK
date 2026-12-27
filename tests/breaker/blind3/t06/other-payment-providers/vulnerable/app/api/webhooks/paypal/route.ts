import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const transmissionId = request.headers.get("paypal-transmission-id");
  const event = await request.json();
  console.log("PayPal webhook", transmissionId, event.event_type);

  if (event.event_type === "PAYMENT.CAPTURE.COMPLETED") {
    const { error } = await supabaseAdmin.rpc("add_credits", {
      p_email: event.resource.payer.email_address,
      p_pack: event.resource.custom_id,
    });
    if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  }
  return NextResponse.json({ status: "ok" });
}
