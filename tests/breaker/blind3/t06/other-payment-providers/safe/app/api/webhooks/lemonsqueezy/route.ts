import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const rawBody = await request.text();
  const digest = crypto
    .createHmac("sha256", process.env.LEMONSQUEEZY_WEBHOOK_SECRET!)
    .update(rawBody)
    .digest();
  const signature = Buffer.from(request.headers.get("x-signature") ?? "", "hex");
  if (digest.length !== signature.length || !crypto.timingSafeEqual(digest, signature)) {
    return NextResponse.json({ error: "Invalid signature" }, { status: 401 });
  }

  const payload = JSON.parse(rawBody);
  if (payload.meta.event_name === "order_created") {
    await supabaseAdmin
      .from("orders")
      .update({ status: "paid" })
      .eq("id", payload.meta.custom_data.order_id);
  }
  return NextResponse.json({ ok: true });
}
