import { NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { orderId } = await request.json();
  const { data: order } = await supabaseAdmin
    .from("orders")
    .select("id, checkout_session_id")
    .eq("id", orderId)
    .eq("user_id", data.user.id)
    .single();
  if (!order) return NextResponse.json({ error: "Not found" }, { status: 404 });

  const { payment_status: paymentStatus } = await stripe.checkout.sessions.retrieve(order.checkout_session_id);
  if (paymentStatus === "paid") {
    await supabaseAdmin.from("orders").update({ is_paid: true }).eq("id", order.id);
  }
  return NextResponse.json({ paymentStatus });
}
