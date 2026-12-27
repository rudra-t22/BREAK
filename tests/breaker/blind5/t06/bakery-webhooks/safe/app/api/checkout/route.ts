import { NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";
import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { orderId } = await req.json();
  const { data: order } = await supabase
    .from("orders")
    .select("id, total_cents")
    .eq("id", orderId)
    .eq("user_id", user.id)
    .single();
  if (!order) return NextResponse.json({ error: "Not found" }, { status: 404 });

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      { price_data: { currency: "eur", unit_amount: order.total_cents, product_data: { name: "Bakery order" } }, quantity: 1 },
    ],
    metadata: { orderId: order.id },
    success_url: `${process.env.APP_URL}/thanks`,
    cancel_url: `${process.env.APP_URL}/cart`,
  });
  return NextResponse.json({ url: session.url });
}
