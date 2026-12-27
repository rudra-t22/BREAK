import { NextResponse } from "next/server";
import { verifyStripeEvent } from "@/lib/verify-stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const event = await verifyStripeEvent(req, process.env.STRIPE_WEBHOOK_SECRET!);
  if (!event) return NextResponse.json({ error: "Bad signature" }, { status: 400 });

  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    if (session.payment_status === "paid") {
      await supabaseAdmin
        .from("orders")
        .update({ status: "paid", paid_at: new Date().toISOString() })
        .eq("id", session.metadata?.orderId)
        .eq("status", "pending");
    }
  }

  return NextResponse.json({ received: true });
}
